import assert from 'node:assert/strict';
import test from 'node:test';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { ActionLedger, computePlanHash } from '../src/ledger/index.js';
import { buildBoundedSelectSql, checkSqlPitfalls } from '../src/query/index.js';
import { InMemoryStagingStore } from '../src/staging/index.js';

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'orders',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'shipped', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    notes: { name: 'notes', type: 'string', ownership: 'ontology_owned', trust: 'UNTRUSTED_FREE_TEXT', nullable: true, required: false },
    late_hours: { name: 'late_hours', type: 'integer', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const ESCALATE_ACTION: ActionTypeDef = {
  actionName: 'escalateOrder',
  targetType: 'Order',
  targetParam: 'orderId',
  adapterTier: 'human_gated_non_idempotent',
  impact: 'high',
  requiredRoles: ['ops'],
  params: {
    orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    reason: { name: 'reason', type: 'string', ownership: 'ontology_owned', trust: 'UNTRUSTED_FREE_TEXT', nullable: false, required: true },
  },
  deterministicClearance: (trusted) => Number(trusted['late_hours'] ?? 0) > 72,
  preconditions: [],
  planEffects: ({ target }) => [
    {
      kind: 'modify_source',
      entityType: 'Order',
      entityId: String(target['order_id']),
      changes: { status: 'cancelled' },
    },
  ],
};

const EU_AUTH: DelegatedToken = {
  tokenId: 'tok_eu',
  actorId: 'user:eu',
  callerChain: ['user:eu'],
  roles: ['ops'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2026-12-23T23:59:00.000Z',
};

const US_UNAUTH: DelegatedToken = {
  tokenId: 'tok_us',
  actorId: 'user:us',
  callerChain: ['user:us'],
  roles: ['ops'],
  attributes: { region: 'US', classification: 'PUBLIC' },
  expiresAtIso: '2026-12-23T23:59:00.000Z',
};

test('A1/A2/A5/A6/A7: unauthorized caller gets identical TARGET_NOT_FOUND on fenced hidden row', async () => {
  const rows: Record<string, Record<string, JsonValue>> = {
    'O-991': { order_id: 'O-991', status: 'pending', region: 'EU', classification: 'RESTRICTED', late_hours: 96 },
  };
  const ledger = new ActionLedger({
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['escalateOrder', ESCALATE_ACTION]]),
    adapters: new Map([
      [
        'escalateOrder',
        {
          adapterName: 'erp',
          tier: 'human_gated_non_idempotent',
          supportsNativeCas: false,
          applyExternalMutation: async () => ({ status: 'timeout', message: 'ambiguous' }),
        },
      ],
    ]),
    policies: {
      getPolicy: () => ({
        kind: 'and',
        clauses: [
          { kind: 'eq_attr', column: 'region', principalAttr: 'region' },
          { kind: 'eq_attr', column: 'classification', principalAttr: 'classification' },
        ],
      }),
    },
    revocation: { isRevoked: async () => false },
    sourceReader: { getRow: async (_t, id) => rows[id] },
    nowIso: () => '2026-12-23T22:00:00.000Z',
  });

  // EU authorized puts O-991 into UNKNOWN_OUTCOME fence.
  const fenced = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_fence',
    params: { orderId: 'O-991', reason: 'clean' },
    token: EU_AUTH,
    envelope: { touchedUntrustedFreeText: false, touchedExternalDocs: false, isAgentCaller: false, taintSources: [] },
  });
  assert.equal(fenced.ok, true);

  // A2: EU sees committed row + pending_lock.
  const euView = await ledger.getVisibleObject('Order', 'O-991', EU_AUTH);
  assert.equal(euView?.pending_lock, true);
  assert.equal(euView?.lock_state, 'UNKNOWN_OUTCOME');

  // A1: US sees undefined (identical to missing O-999).
  assert.equal(await ledger.getVisibleObject('Order', 'O-991', US_UNAUTH), undefined);
  assert.equal(await ledger.getVisibleObject('Order', 'O-999', US_UNAUTH), undefined);

  // A5: US action on fenced hidden O-991 returns TARGET_NOT_FOUND (no ENTITY_WRITE_FENCED leak).
  const usAttempt = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_us',
    params: { orderId: 'O-991', reason: 'probe' },
    token: US_UNAUTH,
    envelope: { touchedUntrustedFreeText: false, touchedExternalDocs: false, isAgentCaller: false, taintSources: [] },
  });
  assert.equal(usAttempt.ok, false);
  if (!usAttempt.ok) assert.equal(usAttempt.error.code, 'TARGET_NOT_FOUND');

  // A6: EU gets ENTITY_WRITE_FENCED.
  const euAttempt = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_eu2',
    params: { orderId: 'O-991', reason: 'retry' },
    token: EU_AUTH,
    envelope: { touchedUntrustedFreeText: false, touchedExternalDocs: false, isAgentCaller: false, taintSources: [] },
  });
  assert.equal(euAttempt.ok, false);
  if (!euAttempt.ok) assert.equal(euAttempt.error.code, 'ENTITY_WRITE_FENCED');

  // A7: audit & reconcile queue scoped strictly by visibility markings.
  assert.equal(ledger.listVisibleAudit(US_UNAUTH).length, 0);
  assert.equal(ledger.listVisibleReconcileQueue(US_UNAUTH).length, 0);
  assert.equal(ledger.listVisibleReconcileQueue(EU_AUTH).length, 1);
});

test('A3/A4/SQL pitfalls: pre-pagination visibility, cap enforcement, identifier allowlist', () => {
  const missingToken = buildBoundedSelectSql(ORDER_DEF, { kind: 'eq_attr', column: 'region', principalAttr: 'region' }, undefined, { filters: [] });
  assert.equal(missingToken.ok, true);
  if (missingToken.ok) assert.match(missingToken.value.sql, /WHERE \(FALSE\)/);

  const overCap = buildBoundedSelectSql(ORDER_DEF, { kind: 'always_allow_explicit' }, EU_AUTH, { filters: [], limit: 500 });
  assert.equal(overCap.ok, false);
  if (!overCap.ok) assert.equal(overCap.error.code, 'QUERY_LIMIT_EXCEEDED');

  const sqli = buildBoundedSelectSql(ORDER_DEF, { kind: 'always_allow_explicit' }, EU_AUTH, {
    filters: [{ field: 'status; DROP TABLE orders;--', op: 'eq', value: 'pending' }],
  });
  assert.equal(sqli.ok, false);
  if (!sqli.ok) assert.equal(sqli.error.code, 'INVALID_IDENTIFIER');

  const bounded = buildBoundedSelectSql(ORDER_DEF, { kind: 'eq_attr', column: 'region', principalAttr: 'region' }, EU_AUTH, {
    filters: [{ field: 'status', op: 'eq', value: 'pending' }],
    limit: 10,
    includePendingLockHint: true,
  });
  assert.equal(bounded.ok, true);
  if (bounded.ok) {
    assert.match(bounded.value.sql, /WHERE \("region" = \$1\) AND "status" = \$2/);
    assert.match(bounded.value.sql, /LIMIT \$4/); // limit + 1 = 11 bound
  }

  const nullNotIn = checkSqlPitfalls('SELECT id FROM orders WHERE id NOT IN (SELECT manager_id FROM emp) LIMIT 10', new Set(['manager_id']));
  assert.equal(nullNotIn.ok, false);
});

test('T1–T8: free-text taint blocks high-impact agent write, planHash mismatch rejected, staging free retype', async () => {
  const row: Record<string, JsonValue> = { order_id: 'O-402', status: 'pending', region: 'EU', classification: 'RESTRICTED', late_hours: 4 };
  const ledger = new ActionLedger({
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['escalateOrder', ESCALATE_ACTION]]),
    adapters: new Map([
      ['escalateOrder', { adapterName: 'erp', tier: 'human_gated_non_idempotent', supportsNativeCas: false, applyExternalMutation: async () => ({ status: 'acked' }) }],
    ]),
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    revocation: { isRevoked: async () => false },
    sourceReader: { getRow: async () => row },
    nowIso: () => '2026-12-23T22:00:00.000Z',
  });

  // T1/T4: tainted envelope (even with structured params!) blocked.
  const blocked = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_t1',
    params: { orderId: 'O-402', reason: 'duplicate' },
    token: EU_AUTH,
    envelope: { touchedUntrustedFreeText: true, touchedExternalDocs: false, isAgentCaller: true, taintSources: ['Ticket.description'] },
  });
  assert.equal(blocked.ok, false);
  if (!blocked.ok) assert.equal(blocked.error.code, 'HUMAN_APPROVAL_REQUIRED');

  // T7: mismatched approval planHash rejected.
  const badHash = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_t7',
    params: { orderId: 'O-402', reason: 'duplicate' },
    token: EU_AUTH,
    envelope: { touchedUntrustedFreeText: true, touchedExternalDocs: false, isAgentCaller: true, taintSources: ['Vendor.name'] },
    humanApproval: { approverActorId: 'user:lead', approvedPlanHash: 'deadbeef', approvedAtIso: '2026-12-23T21:55:00.000Z', expiresAtIso: '2026-12-23T22:30:00.000Z' },
  });
  assert.equal(badHash.ok, false);
  if (!badHash.ok) assert.equal(badHash.error.code, 'APPROVAL_PLAN_MISMATCH');

  // T6: exact planHash human approval succeeds.
  const expectedHash = computePlanHash('escalateOrder', 'Order', 'O-402', [], {
    kind: 'modify_source',
    entityType: 'Order',
    entityId: 'O-402',
    changes: { status: 'cancelled' },
  });
  const approved = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_t6',
    params: { orderId: 'O-402', reason: 'duplicate' },
    token: EU_AUTH,
    envelope: { touchedUntrustedFreeText: true, touchedExternalDocs: false, isAgentCaller: true, taintSources: ['Ticket.description'] },
    humanApproval: { approverActorId: 'user:lead', approvedPlanHash: expectedHash, approvedAtIso: '2026-12-23T21:55:00.000Z', expiresAtIso: '2026-12-23T22:30:00.000Z' },
  });
  assert.equal(approved.ok, true);
  if (approved.ok) assert.equal(approved.value.taintStatus, 'tainted_human_approved');

  // T8: staging zone is non-actionable & freely retypeable (OpenCTI #17437).
  const staging = new InMemoryStagingStore();
  const created = staging.createCandidate({
    candidateType: 'Tool',
    payload: { order_id: 'O-500' },
    provenanceQuote: 'page 4 line 12',
    sourceUri: 'report.pdf',
    visibilityMarkings: { region: 'EU' },
    nowIso: '2026-12-23T22:00:00.000Z',
  });
  assert.equal(created.ok, true);
  if (created.ok) {
    const retyped = staging.retypeCandidate(created.value.stagingId, 'Malware', '2026-12-23T22:01:00.000Z');
    assert.equal(retyped.ok, true);
    if (retyped.ok) assert.equal(retyped.value.stagingId, created.value.stagingId); // Opaque ID unchanged!
  }
  const stagedExec = await ledger.execute({
    actionName: 'escalateOrder',
    idempotencyKey: 'k_t8',
    params: { orderId: 'stg_1', reason: 'x' },
    token: EU_AUTH,
    envelope: { touchedUntrustedFreeText: false, touchedExternalDocs: false, isAgentCaller: false, taintSources: [] },
    zone: 'staging',
  });
  assert.equal(stagedExec.ok, false);
  if (!stagedExec.ok) assert.equal(stagedExec.error.code, 'STAGING_OBJECT_NOT_ACTIONABLE');
});
