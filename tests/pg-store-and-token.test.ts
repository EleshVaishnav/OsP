import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import type { AddressInfo } from 'node:net';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken, verifySignedToken } from '../src/policy/token.js';
import { PgLedgerStore, PgRevocationLookup, type SqlClientLike, type TxPoolLike } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { createVisraHttpHandler } from '../src/main.js';

const TEST_SIGNING_KEY = 'visra-test-signing-key-32-bytes-minimum!!';

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'orders',
  markingFields: ['region'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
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
    { kind: 'modify_overlay', entityType: 'Order', entityId: String(target['order_id']), changes: { assignee: 'ops:done' } },
  ],
};

function makeToken(overrides: Partial<DelegatedToken> = {}): DelegatedToken {
  return {
    tokenId: 'tok_pg_1',
    actorId: 'user:ops-eu',
    callerChain: ['user:ops-eu'],
    roles: ['ops'],
    attributes: { region: 'EU' },
    expiresAtIso: '2026-12-25T00:00:00.000Z',
    ...overrides,
  };
}

/**
 * Minimal SQL-capturing Postgres test double verifying exact transaction boundaries
 * (BEGIN -> FOR UPDATE -> INSERT PENDING -> COMMIT BEFORE external call).
 */
function createRecordingPgPool() {
  const sqlLog: string[] = [];
  const journal = new Map<string, Record<string, unknown>>();
  const fences = new Map<string, Record<string, unknown>>();
  const overlays = new Map<string, Record<string, unknown>>();
  const audits: Record<string, unknown>[] = [];
  const revoked = new Set<string>();
  const staging = new Map<string, Record<string, unknown>>();

  const execSql = async (text: string, values: readonly unknown[] = []) => {
    const clean = text.replace(/\s+/g, ' ').trim();
    sqlLog.push(clean);

    if (clean === 'BEGIN' || clean === 'COMMIT' || clean === 'ROLLBACK') {
      return { rows: [], rowCount: 0 };
    }
    if (clean.includes('FROM "visra_revoked_tokens"')) {
      const id = String(values[0]);
      return { rows: revoked.has(id) ? [{ '?column?': 1 }] : [], rowCount: revoked.has(id) ? 1 : 0 };
    }
    if (clean.startsWith('INSERT INTO "visra_revoked_tokens"')) {
      revoked.add(String(values[0]));
      return { rows: [], rowCount: 1 };
    }
    if (clean.includes('FROM "visra_action_journal" WHERE "idempotency_key"')) {
      const key = String(values[0]);
      const found = Array.from(journal.values()).find((r) => r['idempotency_key'] === key);
      return { rows: found ? [found] : [], rowCount: found ? 1 : 0 };
    }
    if (clean.includes('FROM "visra_action_journal" WHERE "action_id"')) {
      const found = journal.get(String(values[0]));
      return { rows: found ? [found] : [], rowCount: found ? 1 : 0 };
    }
    if (clean.includes('FROM "visra_entity_fences"') && clean.startsWith('SELECT')) {
      const fk = `${String(values[0])}\0${String(values[1])}`;
      const f = fences.get(fk);
      return { rows: f ? [f] : [], rowCount: f ? 1 : 0 };
    }
    if (clean.startsWith('INSERT INTO "visra_action_journal"')) {
      const row: Record<string, unknown> = {
        action_id: values[0],
        action_type: values[1],
        idempotency_key: values[2],
        entity_type: values[3],
        entity_id: values[4],
        state: 'PENDING',
        adapter_tier: values[5],
        correlation_id: values[6],
        actor_id: values[7],
        caller_chain: JSON.parse(String(values[8])),
        token_expires_at: values[9],
        dispatched_at: null,
        retry_count: 0,
        max_retries: values[10],
        taint_status: values[11],
        plan_hash: values[12],
        local_delta: JSON.parse(String(values[13])),
        ext_op: values[14] ? JSON.parse(String(values[14])) : null,
        visibility_markings: JSON.parse(String(values[15])),
        last_error_code: null,
        last_error_detail: null,
        created_at: values[16],
        updated_at: values[16],
      };
      journal.set(String(values[0]), row);
      return { rows: [row], rowCount: 1 };
    }
    if (clean.startsWith('INSERT INTO "visra_entity_fences"')) {
      const fk = `${String(values[0])}\0${String(values[1])}`;
      fences.set(fk, {
        entity_type: values[0],
        entity_id: values[1],
        action_id: values[2],
        lock_state: 'PENDING',
        acquired_at: values[3],
      });
      return { rows: [], rowCount: 1 };
    }
    if (clean.startsWith('UPDATE "visra_action_journal" SET "dispatched_at"')) {
      const row = journal.get(String(values[0]));
      if (row) row['dispatched_at'] = values[1];
      return { rows: [], rowCount: 1 };
    }
    if (clean.startsWith('UPDATE "visra_action_journal" SET "state"')) {
      const row = journal.get(String(values[0]));
      if (row) {
        row['state'] = values[1];
        row['last_error_code'] = values[2];
        row['last_error_detail'] = values[3];
        row['updated_at'] = values[4];
      }
      return { rows: [], rowCount: 1 };
    }
    if (clean.startsWith('DELETE FROM "visra_entity_fences"')) {
      fences.delete(`${String(values[0])}\0${String(values[1])}`);
      return { rows: [], rowCount: 1 };
    }
    if (clean.startsWith('UPDATE "visra_entity_fences"')) {
      const f = fences.get(`${String(values[0])}\0${String(values[1])}`);
      if (f) f['lock_state'] = values[3];
      return { rows: [], rowCount: 1 };
    }
    if (clean.startsWith('INSERT INTO "visra_ontology_overlay"')) {
      const okKey = `${String(values[0])}\0${String(values[1])}\0${String(values[2])}`;
      overlays.set(okKey, {
        entity_type: values[0],
        entity_id: values[1],
        property_name: values[2],
        value_json: JSON.parse(String(values[3])),
      });
      return { rows: [], rowCount: 1 };
    }
    if (clean.includes('FROM "visra_ontology_overlay"')) {
      const prefix = `${String(values[0])}\0${String(values[1])}\0`;
      const matched = Array.from(overlays.entries())
        .filter(([k]) => k.startsWith(prefix))
        .map(([, v]) => ({ property_name: v['property_name'], value_json: v['value_json'] }));
      return { rows: matched, rowCount: matched.length };
    }
    if (clean.startsWith('INSERT INTO "visra_audit_log"')) {
      audits.push({
        audit_id: values[0],
        action_id: values[1],
        event_type: values[2],
        action_type: values[3],
        entity_type: values[4],
        entity_id: values[5],
        outcome_state: values[8],
        visibility_markings: JSON.parse(String(values[11])),
      });
      return { rows: [], rowCount: 1 };
    }
    if (clean.startsWith('INSERT INTO "visra_staging_candidates"')) {
      const row = {
        staging_id: values[0],
        candidate_type: values[1],
        payload_json: JSON.parse(String(values[2])),
        provenance_quote: values[3],
        source_uri: values[4],
        visibility_markings: JSON.parse(String(values[5])),
        promoted_entity_pk: null,
        promoted_at: null,
        promoted_by: null,
        created_at: values[6],
        updated_at: values[6],
      };
      staging.set(String(values[0]), row);
      return { rows: [row], rowCount: 1 };
    }
    if (clean.includes('FROM "visra_staging_candidates"')) {
      const row = staging.get(String(values[0]));
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (clean.startsWith('UPDATE "visra_staging_candidates"')) {
      const row = staging.get(String(values[0]));
      if (row) {
        row['candidate_type'] = values[1];
        row['updated_at'] = values[2];
      }
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (clean.startsWith('SELECT COUNT(*)')) {
      return { rows: [{ total_count: 1 }], rowCount: 1 };
    }
    if (clean.startsWith('SELECT t.')) {
      return { rows: [{ order_id: 'O-1', status: 'pending', region: 'EU', pending_lock: false }], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  };

  const client: SqlClientLike & { release(): void } = {
    query: (text, values) => execSql(text, values) as never,
    release: () => undefined,
  };
  const pool: TxPoolLike = {
    query: (text, values) => execSql(text, values) as never,
    connect: async () => client,
  };
  return { pool, sqlLog, journal, fences, overlays, audits, revoked, staging };
}

test('token signer/verifier: HMAC-SHA256 rejects tampered, expired, and weak keys', () => {
  assert.equal(signDelegatedToken(makeToken(), 'too-short').ok, false);

  const signed = signDelegatedToken(makeToken(), TEST_SIGNING_KEY);
  assert.equal(signed.ok, true);
  if (!signed.ok) return;

  const good = verifySignedToken(signed.value, TEST_SIGNING_KEY, '2026-12-24T00:00:00.000Z');
  assert.equal(good.ok, true);
  if (good.ok) assert.equal(good.value.actorId, 'user:ops-eu');

  // Expired check
  const expired = verifySignedToken(signed.value, TEST_SIGNING_KEY, '2026-12-26T00:00:00.000Z');
  assert.equal(expired.ok, false);
  if (!expired.ok) assert.equal(expired.error.code, 'TOKEN_EXPIRED');

  // Tampered payload
  const parts = signed.value.split('.');
  const fakePayload = Buffer.from(JSON.stringify({ ...makeToken(), roles: ['admin'] })).toString('base64url');
  const tampered = verifySignedToken(`${parts[0]}.${fakePayload}.${parts[2]}`, TEST_SIGNING_KEY, '2026-12-24T00:00:00.000Z');
  assert.equal(tampered.ok, false);
  if (!tampered.ok) assert.equal(tampered.error.code, 'UNAUTHORIZED');
});

test('PgLedgerStore enforces journal-first COMMIT BEFORE external adapter dispatch (I1)', async () => {
  const db = createRecordingPgPool();
  let commitSeenBeforeDispatch = false;
  let dispatchLogIndex = -1;

  const store = new PgLedgerStore({
    writePool: db.pool,
    readOnlyPool: db.pool,
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
    adapters: new Map([
      [
        'cancelOrder',
        {
          adapterName: 'erp_manual',
          tier: 'human_gated_non_idempotent',
          supportsNativeCas: false,
          applyExternalMutation: async () => {
            dispatchLogIndex = db.sqlLog.length;
            commitSeenBeforeDispatch =
              db.sqlLog.some((q) => q.startsWith('INSERT INTO "visra_action_journal"')) &&
              db.sqlLog.includes('COMMIT');
            return { status: 'acked' };
          },
        },
      ],
    ]),
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    sourceReader: { getRow: async () => ({ order_id: 'O-1', status: 'pending', region: 'EU' }) },
    nowIso: () => '2026-12-24T00:00:00.000Z',
  });

  const res = await store.execute({
    actionName: 'cancelOrder',
    idempotencyKey: 'pg_idem_1',
    params: { orderId: 'O-1' },
    token: makeToken(),
    envelope: { touchedUntrustedFreeText: false, touchedExternalDocs: false, isAgentCaller: false, taintSources: [] },
  });
  assert.equal(res.ok, true);
  assert.equal(commitSeenBeforeDispatch, true);
  assert.ok(dispatchLogIndex > 0);
  assert.ok(db.sqlLog.some((q) => q.includes('FOR UPDATE')));
  assert.equal(db.fences.size, 0);
  assert.equal(db.overlays.size, 1);
  assert.equal(db.audits.length, 1);
});

test('PgStagingStore persists and freely retypes drafts in Postgres (I7)', async () => {
  const db = createRecordingPgPool();
  const policies = { getPolicy: () => ({ kind: 'eq_attr' as const, column: 'region', principalAttr: 'region' }) };
  const staging = new PgStagingStore({ writePool: db.pool, readOnlyPool: db.pool, policies });

  const created = await staging.createCandidate({
    candidateType: 'Tool',
    payload: { order_id: 'O-7' },
    provenanceQuote: 'doc line 3',
    sourceUri: 'memo.txt',
    visibilityMarkings: { region: 'EU' },
    nowIso: '2026-12-24T00:00:00.000Z',
  });
  assert.equal(created.ok, true);
  if (!created.ok) return;

  // US caller cannot retype EU staging record (returns TARGET_NOT_FOUND).
  const blocked = await staging.retypeCandidate({
    stagingId: created.value.stagingId,
    newCandidateType: 'Malware',
    token: makeToken({ attributes: { region: 'US' } }),
    nowIso: '2026-12-24T00:01:00.000Z',
  });
  assert.equal(blocked.ok, false);
  if (!blocked.ok) assert.equal(blocked.error.code, 'TARGET_NOT_FOUND');

  // EU caller freely retypes keeping the same opaque stagingId.
  const retyped = await staging.retypeCandidate({
    stagingId: created.value.stagingId,
    newCandidateType: 'Malware',
    token: makeToken({ attributes: { region: 'EU' } }),
    nowIso: '2026-12-24T00:01:00.000Z',
  });
  assert.equal(retyped.ok, true);
  if (retyped.ok) {
    assert.equal(retyped.value.stagingId, created.value.stagingId);
    assert.equal(retyped.value.candidateType, 'Malware');
  }
});

test('Live HTTP server enforces fail-closed Bearer auth, masked 404, and bounded search', async () => {
  const db = createRecordingPgPool();
  const policies = { getPolicy: () => ({ kind: 'eq_attr' as const, column: 'region', principalAttr: 'region' }) };
  const objectTypes = new Map([['Order', ORDER_DEF]]);
  const actionTypes = new Map([['cancelOrder', CANCEL_ACTION]]);
  const ledger = new PgLedgerStore({
    writePool: db.pool,
    readOnlyPool: db.pool,
    objectTypes,
    actionTypes,
    adapters: new Map(),
    policies,
    sourceReader: {
      getRow: async (_t, id): Promise<Readonly<Record<string, JsonValue>> | undefined> =>
        id === 'O-1' ? { order_id: 'O-1', status: 'pending', region: 'EU' } : undefined,
    },
    nowIso: () => '2026-12-24T00:00:00.000Z',
  });
  const staging = new PgStagingStore({ writePool: db.pool, readOnlyPool: db.pool, policies });
  const handler = createVisraHttpHandler({
    ledger,
    staging,
    objectTypes,
    actionTypes,
    policies,
    signingKey: TEST_SIGNING_KEY,
    revocation: new PgRevocationLookup(db.pool),
    nowIso: () => '2026-12-24T00:00:00.000Z',
  });

  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);

    // Operator Console UI served with strict CSP (zero unsafe-inline).
    const uiRes = await fetch(`${base}/ui`);
    assert.equal(uiRes.status, 200);
    const csp = uiRes.headers.get('content-security-policy') ?? '';
    assert.match(csp, /script-src 'self'/);
    assert.ok(!csp.includes('unsafe-inline'));
    assert.equal(uiRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal((await fetch(`${base}/ui/app.js`)).status, 200);
    assert.equal((await fetch(`${base}/ui/styles.css`)).status, 200);
    assert.equal((await fetch(`${base}/favicon.ico`)).status, 204);

    const noAuth = await fetch(`${base}/api/v1/objects/Order/O-1`);
    assert.equal(noAuth.status, 401);

    const euToken = signDelegatedToken(makeToken({ attributes: { region: 'EU' } }), TEST_SIGNING_KEY);
    const usToken = signDelegatedToken(makeToken({ tokenId: 'tok_us', attributes: { region: 'US' } }), TEST_SIGNING_KEY);
    assert.equal(euToken.ok && usToken.ok, true);
    if (!euToken.ok || !usToken.ok) return;

    const usLookup = await fetch(`${base}/api/v1/objects/Order/O-1`, {
      headers: { authorization: `Bearer ${usToken.value}` },
    });
    assert.equal(usLookup.status, 404);

    const euLookup = await fetch(`${base}/api/v1/objects/Order/O-1`, {
      headers: { authorization: `Bearer ${euToken.value}` },
    });
    assert.equal(euLookup.status, 200);

    const searchRes = await fetch(`${base}/api/v1/objects/Order/search`, {
      method: 'POST',
      headers: { authorization: `Bearer ${euToken.value}`, 'content-type': 'application/json' },
      body: JSON.stringify({ filters: [{ field: 'status', op: 'eq', value: 'pending' }], limit: 10 }),
    });
    assert.equal(searchRes.status, 200);
    const searchJson = (await searchRes.json()) as { ok: boolean; value: { totalVisibleCount: number } };
    assert.equal(searchJson.ok, true);
    assert.equal(searchJson.value.totalVisibleCount, 1);

    // Revoke token -> immediate 401 on next request.
    await ledger.getRevocationStore().revoke('tok_pg_1', 'compromised');
    const afterRevoke = await fetch(`${base}/api/v1/objects/Order/O-1`, {
      headers: { authorization: `Bearer ${euToken.value}` },
    });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
