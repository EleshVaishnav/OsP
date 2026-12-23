import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canonicalLockKeyOrder,
  type ActionTypeDef,
  type JsonValue,
  type ObjectTypeDef,
} from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import type { AdapterSpec } from '../src/adapters/index.js';
import { ActionLedger } from '../src/ledger/index.js';

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'orders',
  markingFields: ['region'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'shipped', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    assignee: { name: 'assignee', type: 'string', ownership: 'ontology_owned', trust: 'TRUSTED_STRUCTURED', nullable: true, required: false },
  },
};

const CLEAN_ENVELOPE = {
  touchedUntrustedFreeText: false,
  touchedExternalDocs: false,
  isAgentCaller: false,
  taintSources: [],
} as const;

function makeToken(overrides: Partial<DelegatedToken> = {}): DelegatedToken {
  return {
    tokenId: 'tok_1',
    actorId: 'user:ops',
    callerChain: ['user:ops'],
    roles: ['ops'],
    attributes: { region: 'EU' },
    expiresAtIso: '2026-12-23T23:00:00.000Z',
    ...overrides,
  };
}

function makeCancelAction(tier: ActionTypeDef['adapterTier']): ActionTypeDef {
  return {
    actionName: 'cancelOrder',
    targetType: 'Order',
    targetParam: 'orderId',
    adapterTier: tier,
    impact: 'high',
    requiredRoles: ['ops'],
    params: {
      orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    },
    preconditions: [
      {
        id: 'not_shipped',
        description: 'Shipped orders cannot be cancelled',
        evaluate: ({ target }) =>
          target['status'] === 'shipped'
            ? { code: 'PRECONDITION_REJECTED', message: 'already shipped' }
            : undefined,
      },
    ],
    planEffects: ({ target }) => [
      {
        kind: 'modify_source',
        entityType: 'Order',
        entityId: String(target['order_id']),
        changes: { status: 'cancelled' },
      },
      {
        kind: 'modify_overlay',
        entityType: 'Order',
        entityId: String(target['order_id']),
        changes: { assignee: 'ops:cancelled-queue' },
      },
    ],
  };
}

function makeBaseRow(overrides: Record<string, JsonValue> = {}): Record<string, JsonValue> {
  return { order_id: 'O-1', status: 'pending', region: 'EU', ...overrides };
}

test('C3: token revoked after PENDING commit and before dispatch -> ABORTED_EXPIRED', async () => {
  let revoked = false;
  let extCalls = 0;
  const adapter: AdapterSpec = {
    adapterName: 'erp_idem',
    tier: 'idempotent',
    supportsNativeCas: true,
    applyExternalMutation: async () => {
      extCalls += 1;
      return { status: 'acked' };
    },
  };
  const ledger = new ActionLedger({
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['cancelOrder', makeCancelAction('idempotent')]]),
    adapters: new Map([['cancelOrder', adapter]]),
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    revocation: { isRevoked: async () => revoked },
    sourceReader: { getRow: async () => makeBaseRow() },
    nowIso: () => '2026-12-23T22:00:00.000Z',
    faultHook: (pt) => {
      if (pt === 'after_pending_commit') revoked = true;
    },
  });

  const res = await ledger.execute({
    actionName: 'cancelOrder',
    idempotencyKey: 'idem_c3',
    params: { orderId: 'O-1' },
    token: makeToken(),
    envelope: CLEAN_ENVELOPE,
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.value.state, 'ABORTED_EXPIRED');
    assert.equal(extCalls, 0);
    assert.equal(ledger.hasActiveFence('Order', 'O-1'), undefined);
  }
});

test('Tightened C4/C5: idempotent timeout + token expiry AFTER dispatch -> UNKNOWN_OUTCOME (not ABORTED_EXPIRED)', async () => {
  let clock = '2026-12-23T22:00:00.000Z';
  const adapter: AdapterSpec = {
    adapterName: 'erp_idem',
    tier: 'idempotent',
    supportsNativeCas: false,
    applyExternalMutation: async () => {
      clock = '2026-12-23T23:59:00.000Z'; // expires mid-flight!
      return { status: 'timeout', message: 'socket hung up' };
    },
  };
  const ledger = new ActionLedger({
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['cancelOrder', makeCancelAction('idempotent')]]),
    adapters: new Map([['cancelOrder', adapter]]),
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    revocation: { isRevoked: async () => false },
    sourceReader: { getRow: async () => makeBaseRow() },
    nowIso: () => clock,
  });

  const res = await ledger.execute({
    actionName: 'cancelOrder',
    idempotencyKey: 'idem_c4_exp',
    params: { orderId: 'O-1' },
    token: makeToken({ expiresAtIso: '2026-12-23T23:00:00.000Z' }),
    envelope: CLEAN_ENVELOPE,
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.value.state, 'UNKNOWN_OUTCOME');
    assert.ok(ledger.hasActiveFence('Order', 'O-1'));
  }
});

test('C5: idempotent timeout then retry ack -> APPLIED once with overlay committed', async () => {
  let attempts = 0;
  const seenKeys: string[] = [];
  const adapter: AdapterSpec = {
    adapterName: 'erp_idem',
    tier: 'idempotent',
    supportsNativeCas: false,
    applyExternalMutation: async (req) => {
      attempts += 1;
      seenKeys.push(req.idempotencyKey);
      return attempts === 1 ? { status: 'timeout', message: 'timeout' } : { status: 'acked' };
    },
  };
  const ledger = new ActionLedger({
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['cancelOrder', makeCancelAction('idempotent')]]),
    adapters: new Map([['cancelOrder', adapter]]),
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    revocation: { isRevoked: async () => false },
    sourceReader: { getRow: async () => makeBaseRow() },
    nowIso: () => '2026-12-23T22:00:00.000Z',
  });

  const res = await ledger.execute({
    actionName: 'cancelOrder',
    idempotencyKey: 'idem_c5',
    params: { orderId: 'O-1' },
    token: makeToken(),
    envelope: CLEAN_ENVELOPE,
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.value.state, 'APPLIED');
    assert.deepEqual(seenKeys, ['idem_c5', 'idem_c5']);
    assert.equal(ledger.getOverlay('Order', 'O-1')['assignee'], 'ops:cancelled-queue');
  }
});

test('C7 & C8: reconcilable_read_after_write uses correlationId and flags overwrite as DRIFT_CONFLICT', async () => {
  for (const [probeStatus, expectedState] of [
    ['correlation_present', 'APPLIED'],
    ['correlation_mismatch_overwritten', 'DRIFT_CONFLICT'],
    ['correlation_absent_final', 'ROLLED_BACK'],
    ['ambiguous_or_error', 'UNKNOWN_OUTCOME'],
  ] as const) {
    const adapter: AdapterSpec = {
      adapterName: 'erp_rec',
      tier: 'reconcilable_read_after_write',
      supportsNativeCas: true,
      correlationTokenField: 'last_mutation_id',
      readOnlyCredentialRef: 'cred_ro',
      writeCredentialRef: 'cred_rw',
      applyExternalMutation: async () => ({ status: 'timeout', message: 'timeout' }),
      readOnlyProbe: async () =>
        probeStatus === 'correlation_mismatch_overwritten'
          ? { status: probeStatus, observedCorrelationId: 'cor_other' }
          : probeStatus === 'ambiguous_or_error'
            ? { status: probeStatus, message: '503' }
            : { status: probeStatus },
    };
    const ledger = new ActionLedger({
      objectTypes: new Map([['Order', ORDER_DEF]]),
      actionTypes: new Map([['cancelOrder', makeCancelAction('reconcilable_read_after_write')]]),
      adapters: new Map([['cancelOrder', adapter]]),
      policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
      revocation: { isRevoked: async () => false },
      sourceReader: { getRow: async () => makeBaseRow() },
      nowIso: () => '2026-12-23T22:00:00.000Z',
    });
    const res = await ledger.execute({
      actionName: 'cancelOrder',
      idempotencyKey: `idem_${probeStatus}`,
      params: { orderId: 'O-1' },
      token: makeToken(),
      envelope: CLEAN_ENVELOPE,
    });
    assert.equal(res.ok, true);
    if (res.ok) assert.equal(res.value.state, expectedState);
  }
});

test('C11 + operator resolution: human_gated_non_idempotent holds fence until evidence attached', async () => {
  let calls = 0;
  const adapter: AdapterSpec = {
    adapterName: 'erp_manual',
    tier: 'human_gated_non_idempotent',
    supportsNativeCas: false,
    applyExternalMutation: async () => {
      calls += 1;
      return { status: 'timeout', message: 'ambiguous' };
    },
  };
  const ledger = new ActionLedger({
    objectTypes: new Map([['Order', ORDER_DEF]]),
    actionTypes: new Map([['cancelOrder', makeCancelAction('human_gated_non_idempotent')]]),
    adapters: new Map([['cancelOrder', adapter]]),
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    revocation: { isRevoked: async () => false },
    sourceReader: { getRow: async () => makeBaseRow() },
    nowIso: () => '2026-12-23T22:00:00.000Z',
  });
  const first = await ledger.execute({
    actionName: 'cancelOrder',
    idempotencyKey: 'idem_c11',
    params: { orderId: 'O-1' },
    token: makeToken(),
    envelope: CLEAN_ENVELOPE,
  });
  assert.equal(first.ok, true);
  assert.equal(calls, 1); // Never auto-retried!
  if (!first.ok) return;
  assert.equal(first.value.state, 'UNKNOWN_OUTCOME');

  // Empty evidence refused.
  const badResolve = ledger.resolveByOperator({
    actionId: first.value.actionId,
    operatorToken: makeToken({ roles: ['visra_operator'] }),
    resolution: 'APPLIED',
    evidenceRef: '   ',
  });
  assert.equal(badResolve.ok, false);
  if (!badResolve.ok) assert.equal(badResolve.error.code, 'INVALID_OPERATOR_EVIDENCE');

  // Valid operator resolution releases fence and commits overlay.
  const goodResolve = ledger.resolveByOperator({
    actionId: first.value.actionId,
    operatorToken: makeToken({ roles: ['visra_operator'] }),
    resolution: 'APPLIED',
    evidenceRef: 'jira:OPS-4412#erp-receipt-sha256:abc',
  });
  assert.equal(goodResolve.ok, true);
  assert.equal(ledger.hasActiveFence('Order', 'O-1'), undefined);
  assert.equal(ledger.getOverlay('Order', 'O-1')['assignee'], 'ops:cancelled-queue');
});

test('canonicalLockKeyOrder prevents AB-BA local deadlock ordering', () => {
  const a = canonicalLockKeyOrder([
    { entityType: 'Order', entityId: 'O-2' },
    { entityType: 'Customer', entityId: 'C-9' },
    { entityType: 'Order', entityId: 'O-1' },
  ]);
  const b = canonicalLockKeyOrder([
    { entityType: 'Order', entityId: 'O-1' },
    { entityType: 'Order', entityId: 'O-2' },
    { entityType: 'Customer', entityId: 'C-9' },
  ]);
  assert.deepEqual(a, b);
  assert.equal(a[0]?.entityType, 'Customer');
});
