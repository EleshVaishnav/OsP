import assert from 'node:assert/strict';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { buildBoundedSelectSql } from '../src/query/index.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgApprovalStore } from '../src/ledger/approvals.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'visra_test_orders',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'shipped', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    assignee: { name: 'assignee', type: 'string', ownership: 'ontology_owned', trust: 'TRUSTED_STRUCTURED', nullable: true, required: false },
  },
};

const CANCEL_ACTION: ActionTypeDef = {
  actionName: 'cancelOrder',
  targetType: 'Order',
  targetParam: 'orderId',
  adapterTier: 'human_gated_non_idempotent',
  impact: 'high',
  requiredRoles: ['ops'],
  params: {
    orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
  preconditions: [],
  planEffects: ({ target }) => [
    { kind: 'modify_source', entityType: 'Order', entityId: String(target['order_id']), changes: { status: 'cancelled' } },
    { kind: 'modify_overlay', entityType: 'Order', entityId: String(target['order_id']), changes: { assignee: 'ops:pg-resolved' } },
  ],
};

const EU_TOKEN: DelegatedToken = {
  tokenId: 'tok_live_eu',
  actorId: 'user:eu-ops',
  callerChain: ['user:eu-ops'],
  roles: ['ops'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const EU_OPERATOR: DelegatedToken = {
  ...EU_TOKEN,
  tokenId: 'tok_live_op',
  actorId: 'human:eu-operator',
  roles: ['visra_operator'],
};

const US_TOKEN: DelegatedToken = {
  ...EU_TOKEN,
  tokenId: 'tok_live_us',
  actorId: 'user:us-worker',
  attributes: { region: 'US', classification: 'PUBLIC' },
};

const CLEAN_ENV = {
  touchedUntrustedFreeText: false,
  touchedExternalDocs: false,
  isAgentCaller: false,
  taintSources: [],
} as const;

test(
  'Live PostgreSQL 17 integration: RO role enforcement, crash-durable fence, pre-pagination SQL, staging, revocation',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);

    try {
      // Clean tables for idempotent reruns.
      await writePool.query('DROP TABLE IF EXISTS "visra_test_orders"');
      await writePool.query(
        'TRUNCATE "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_staging_candidates", "visra_revoked_tokens", "visra_export_audits", "visra_approval_requests"',
      );
      await writePool.query(`
        CREATE TABLE "visra_test_orders" (
          "order_id" TEXT PRIMARY KEY,
          "status" TEXT NOT NULL,
          "region" TEXT NOT NULL,
          "classification" TEXT NOT NULL,
          "assignee" TEXT
        );
        INSERT INTO "visra_test_orders" VALUES
          ('PG-1', 'pending', 'EU', 'RESTRICTED', NULL),
          ('PG-2', 'pending', 'US', 'PUBLIC', NULL);
      `);
      await writePool.query('GRANT SELECT ON "visra_test_orders" TO visra_ro');

      // 1. Verify Postgres genuinely denies writes on the read-only credential (I5).
      await assert.rejects(
        () => roPool.query(`INSERT INTO "visra_revoked_tokens" ("token_id", "reason") VALUES ('bad', 'must-fail')`),
        /permission denied/i,
      );

      const policies = {
        getPolicy: () => ({
          kind: 'and' as const,
          clauses: [
            { kind: 'eq_attr' as const, column: 'region', principalAttr: 'region' },
            { kind: 'eq_attr' as const, column: 'classification', principalAttr: 'classification' },
          ],
        }),
      };

      const sourceReader = {
        getRow: async (_t: string, id: string): Promise<Readonly<Record<string, JsonValue>> | undefined> => {
          const r = await roPool.query('SELECT * FROM "visra_test_orders" WHERE "order_id" = $1', [id]);
          return r.rows[0] as Readonly<Record<string, JsonValue>> | undefined;
        },
      };

      // 2. First store triggers ambiguous timeout -> UNKNOWN_OUTCOME + durable Postgres fence.
      let externalCalls = 0;
      const store1 = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
        adapters: new Map([
          [
            'cancelOrder',
            {
              adapterName: 'live_manual_erp',
              tier: 'human_gated_non_idempotent',
              supportsNativeCas: false,
              applyExternalMutation: async () => {
                externalCalls += 1;
                return { status: 'timeout', message: 'simulated socket timeout' };
              },
            },
          ],
        ]),
        policies,
        sourceReader,
      });

      const first = await store1.execute({
        actionName: 'cancelOrder',
        idempotencyKey: 'live_idem_1',
        params: { orderId: 'PG-1' },
        token: EU_TOKEN,
        envelope: CLEAN_ENV,
      });
      assert.equal(first.ok, true);
      if (!first.ok) return;
      assert.equal(first.value.state, 'UNKNOWN_OUTCOME');
      assert.equal(externalCalls, 1);

      // 3. Simulate full process restart with a brand-new PgLedgerStore instance.
      const store2 = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
        adapters: new Map([
          [
            'cancelOrder',
            {
              adapterName: 'live_manual_erp',
              tier: 'human_gated_non_idempotent',
              supportsNativeCas: false,
              applyExternalMutation: async () => {
                externalCalls += 1;
                return { status: 'acked' };
              },
            },
          ],
        ]),
        policies,
        sourceReader,
      });

      // Replay with same idempotencyKey returns durable state with zero extra external calls.
      const replay = await store2.execute({
        actionName: 'cancelOrder',
        idempotencyKey: 'live_idem_1',
        params: { orderId: 'PG-1' },
        token: EU_TOKEN,
        envelope: CLEAN_ENV,
      });
      assert.equal(replay.ok, true);
      if (replay.ok) assert.equal(replay.value.state, 'UNKNOWN_OUTCOME');
      assert.equal(externalCalls, 1);

      // Concurrent new action on fenced PG-1 is blocked for EU, masked as TARGET_NOT_FOUND for US.
      const euBlocked = await store2.execute({
        actionName: 'cancelOrder',
        idempotencyKey: 'live_idem_2',
        params: { orderId: 'PG-1' },
        token: EU_TOKEN,
        envelope: CLEAN_ENV,
      });
      assert.equal(euBlocked.ok, false);
      if (!euBlocked.ok) assert.equal(euBlocked.error.code, 'ENTITY_WRITE_FENCED');

      const usBlocked = await store2.execute({
        actionName: 'cancelOrder',
        idempotencyKey: 'live_idem_us',
        params: { orderId: 'PG-1' },
        token: US_TOKEN,
        envelope: CLEAN_ENV,
      });
      assert.equal(usBlocked.ok, false);
      if (!usBlocked.ok) assert.equal(usBlocked.error.code, 'TARGET_NOT_FOUND');

      // 4. Pre-pagination SQL visibility pushdown executed directly on Postgres 17.
      const usQuery = buildBoundedSelectSql(ORDER_DEF, policies.getPolicy(), US_TOKEN, {
        filters: [],
        limit: 10,
        includePendingLockHint: true,
      });
      assert.equal(usQuery.ok, true);
      if (usQuery.ok) {
        const rows = await roPool.query(usQuery.value.sql, [...usQuery.value.params]);
        assert.equal(rows.rows.length, 1);
        assert.equal(rows.rows[0]?.['order_id'], 'PG-2');
        assert.equal(rows.rows[0]?.['pending_lock'], false);
      }

      const euQuery = buildBoundedSelectSql(ORDER_DEF, policies.getPolicy(), EU_TOKEN, {
        filters: [],
        limit: 10,
        includePendingLockHint: true,
      });
      assert.equal(euQuery.ok, true);
      if (euQuery.ok) {
        const rows = await roPool.query(euQuery.value.sql, [...euQuery.value.params]);
        assert.equal(rows.rows.length, 1);
        assert.equal(rows.rows[0]?.['order_id'], 'PG-1');
        assert.equal(rows.rows[0]?.['pending_lock'], true);
      }

      // 5. Operator resolves UNKNOWN_OUTCOME with evidence -> releases fence & writes overlay.
      const resolved = await store2.resolveByOperator({
        actionId: first.value.actionId,
        operatorToken: EU_OPERATOR,
        resolution: 'APPLIED',
        evidenceRef: 'pg-test:verified-receipt-1',
      });
      assert.equal(resolved.ok, true);
      const overlay = await store2.getOverlay('Order', 'PG-1');
      assert.equal(overlay['assignee'], 'ops:pg-resolved');
      assert.equal((await store2.listVisibleReconcileQueue(EU_TOKEN)).length, 0);
      assert.equal((await store2.listVisibleAudit(US_TOKEN)).length, 0);
      assert.ok((await store2.listVisibleAudit(EU_TOKEN)).length >= 2);

      // 6. Staging Zone 1 free retype + atomic Zone 1 -> Zone 2 promotion on real Postgres 17.
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies });
      const draft = await staging.createCandidate({
        candidateType: 'Tool',
        payload: { order_id: 'PG-9', status: 'pending', region: 'EU', classification: 'RESTRICTED' },
        provenanceQuote: 'line 7',
        sourceUri: 'report.pdf',
        visibilityMarkings: { region: 'EU', classification: 'RESTRICTED' },
        nowIso: '2026-12-24T00:00:00.000Z',
      });
      assert.equal(draft.ok, true);
      if (draft.ok) {
        const usRetype = await staging.retypeCandidate({
          stagingId: draft.value.stagingId,
          newCandidateType: 'Malware',
          token: US_TOKEN,
          nowIso: '2026-12-24T00:01:00.000Z',
        });
        assert.equal(usRetype.ok, false);
        const euRetype = await staging.retypeCandidate({
          stagingId: draft.value.stagingId,
          newCandidateType: 'Malware',
          token: EU_TOKEN,
          nowIso: '2026-12-24T00:01:00.000Z',
        });
        assert.equal(euRetype.ok, true);
        if (euRetype.ok) assert.equal(euRetype.value.candidateType, 'Malware');

        // Agent promotion blocked (I7).
        const agentPromote = await staging.promoteCandidate({
          stagingId: draft.value.stagingId,
          targetTypeDef: ORDER_DEF,
          token: EU_TOKEN,
          isAgentCaller: true,
          nowIso: '2026-12-24T00:02:00.000Z',
        });
        assert.equal(agentPromote.ok, false);
        if (!agentPromote.ok) assert.equal(agentPromote.error.code, 'HUMAN_APPROVAL_REQUIRED');

        // Unauthorized US caller gets masked TARGET_NOT_FOUND.
        const usPromote = await staging.promoteCandidate({
          stagingId: draft.value.stagingId,
          targetTypeDef: ORDER_DEF,
          token: US_TOKEN,
          isAgentCaller: false,
          nowIso: '2026-12-24T00:02:00.000Z',
        });
        assert.equal(usPromote.ok, false);
        if (!usPromote.ok) assert.equal(usPromote.error.code, 'TARGET_NOT_FOUND');

        // Human EU promotion succeeds atomically -> row lands in visra_test_orders + audit log.
        const promoted = await staging.promoteCandidate({
          stagingId: draft.value.stagingId,
          targetTypeDef: ORDER_DEF,
          token: EU_TOKEN,
          isAgentCaller: false,
          nowIso: '2026-12-24T00:02:00.000Z',
        });
        assert.equal(promoted.ok, true);
        const zone2Row = await roPool.query('SELECT * FROM "visra_test_orders" WHERE "order_id" = $1', ['PG-9']);
        assert.equal(zone2Row.rows.length, 1);

        // Double promotion rejected.
        const doublePromote = await staging.promoteCandidate({
          stagingId: draft.value.stagingId,
          targetTypeDef: ORDER_DEF,
          token: EU_TOKEN,
          isAgentCaller: false,
          nowIso: '2026-12-24T00:03:00.000Z',
        });
        assert.equal(doublePromote.ok, false);
        if (!doublePromote.ok) assert.equal(doublePromote.error.code, 'PROMOTION_INVALID');
      }

      // Atomic rollback on Zone 2 PK collision leaves staging record unpromoted.
      const dupDraft = await staging.createCandidate({
        candidateType: 'Order',
        payload: { order_id: 'PG-1', status: 'pending', region: 'EU', classification: 'RESTRICTED' },
        provenanceQuote: 'duplicate pk test',
        sourceUri: 'report2.pdf',
        visibilityMarkings: { region: 'EU', classification: 'RESTRICTED' },
        nowIso: '2026-12-24T00:04:00.000Z',
      });
      assert.equal(dupDraft.ok, true);
      if (dupDraft.ok) {
        const dupPromote = await staging.promoteCandidate({
          stagingId: dupDraft.value.stagingId,
          targetTypeDef: ORDER_DEF,
          token: EU_TOKEN,
          isAgentCaller: false,
          nowIso: '2026-12-24T00:04:00.000Z',
        });
        assert.equal(dupPromote.ok, false);
        const checkStg = await roPool.query<{ promoted_entity_pk: string | null }>(
          'SELECT "promoted_entity_pk" FROM "visra_staging_candidates" WHERE "staging_id" = $1',
          [dupDraft.value.stagingId],
        );
        assert.equal(checkStg.rows[0]?.promoted_entity_pk, null);
      }

      // 7. Revocation persists in real Postgres 17.
      await store2.getRevocationStore().revoke('tok_rev_1', 'compromised');
      assert.equal(await store2.getRevocationStore().isRevoked('tok_rev_1'), true);
      assert.equal(await store2.getRevocationStore().isRevoked('tok_not_revoked'), false);

      // 8. Durable human approval workflow on real Postgres 17 (visibility, four-eyes, exact planHash).
      const approvals = new PgApprovalStore({ writePool: txWrite, readOnlyPool: roPool, policies });
      const reqRes = await approvals.createRequest({
        actionName: 'cancelOrder',
        idempotencyKey: 'apr_idem_1',
        entityType: 'Order',
        entityId: 'PG-1',
        params: { orderId: 'PG-1' },
        planHash: 'sha256_exact_plan_hash_123',
        proposedDiff: { status: 'cancelled' },
        taintReasons: ['Ticket.description'],
        requesterToken: { ...EU_TOKEN, actorId: 'agent:support-bot' },
        visibilityMarkings: { region: 'EU', classification: 'RESTRICTED' },
        ttlSeconds: 900,
        nowIso: '2026-12-24T00:00:00.000Z',
      });
      assert.equal(reqRes.ok, true);
      if (!reqRes.ok) return;

      // US caller cannot see or decide EU approval request.
      assert.equal((await approvals.listVisiblePending(US_TOKEN)).length, 0);
      assert.equal((await approvals.listVisiblePending(EU_TOKEN)).length, 1);
      const usDecide = await approvals.decideRequest({
        approvalId: reqRes.value.approvalId,
        approverToken: { ...US_TOKEN, roles: ['visra_operator'] },
        decision: 'APPROVED',
        decisionNote: 'sneaky',
        nowIso: '2026-12-24T00:01:00.000Z',
      });
      assert.equal(usDecide.ok, false);
      if (!usDecide.ok) assert.equal(usDecide.error.code, 'TARGET_NOT_FOUND');

      // Agent principal forbidden from approving.
      const agentDecide = await approvals.decideRequest({
        approvalId: reqRes.value.approvalId,
        approverToken: { ...EU_OPERATOR, actorId: 'agent:sneaky' },
        decision: 'APPROVED',
        decisionNote: 'auto',
        nowIso: '2026-12-24T00:01:00.000Z',
      });
      assert.equal(agentDecide.ok, false);
      if (!agentDecide.ok) assert.equal(agentDecide.error.code, 'FORBIDDEN');

      // Human EU operator approves -> returns grant bound to exact planHash.
      const approved = await approvals.decideRequest({
        approvalId: reqRes.value.approvalId,
        approverToken: EU_OPERATOR,
        decision: 'APPROVED',
        decisionNote: 'verified ticket manually',
        nowIso: '2026-12-24T00:02:00.000Z',
      });
      assert.equal(approved.ok, true);
      if (approved.ok) assert.equal(approved.value.grant?.approvedPlanHash, 'sha256_exact_plan_hash_123');

      // Double-decision rejected.
      const doubleDecide = await approvals.decideRequest({
        approvalId: reqRes.value.approvalId,
        approverToken: EU_OPERATOR,
        decision: 'REJECTED',
        decisionNote: 'too late',
        nowIso: '2026-12-24T00:03:00.000Z',
      });
      assert.equal(doubleDecide.ok, false);

      // Durable grant lookup works for EU, masked TARGET_NOT_FOUND for US.
      const grantOk = await approvals.getApprovedGrant(reqRes.value.approvalId, EU_TOKEN, '2026-12-24T00:05:00.000Z');
      assert.equal(grantOk.ok, true);
      const grantHidden = await approvals.getApprovedGrant(reqRes.value.approvalId, US_TOKEN, '2026-12-24T00:05:00.000Z');
      assert.equal(grantHidden.ok, false);
      if (!grantHidden.ok) assert.equal(grantHidden.error.code, 'TARGET_NOT_FOUND');
    } finally {
      await writePool.end();
      await roPool.end();
    }
  },
);
