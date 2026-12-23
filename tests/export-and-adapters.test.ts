import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assertStorableJson,
  type ActionTypeDef,
  type ObjectTypeDef,
} from '../src/contract/index.js';
import { validateAdapterRegistration, validatePlanEffects } from '../src/adapters/index.js';
import { exportContractIr } from '../src/export/index.js';

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'orders',
  markingFields: ['region'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    note: { name: 'note', type: 'string', ownership: 'ontology_owned', trust: 'UNTRUSTED_FREE_TEXT', nullable: true, required: false },
  },
};

test('I2: reconcilable_read_after_write requires correlationTokenField and distinct RO credential', () => {
  const noToken = validateAdapterRegistration({
    adapterName: 'bad_rec',
    tier: 'reconcilable_read_after_write',
    supportsNativeCas: false,
    readOnlyCredentialRef: 'ro',
    writeCredentialRef: 'rw',
    applyExternalMutation: async () => ({ status: 'acked' }),
    readOnlyProbe: async () => ({ status: 'correlation_present' }),
  });
  assert.equal(noToken.ok, false);
  if (!noToken.ok) assert.equal(noToken.error.code, 'CORRELATION_TOKEN_REQUIRED');

  const sameCred = validateAdapterRegistration({
    adapterName: 'bad_cred',
    tier: 'reconcilable_read_after_write',
    supportsNativeCas: false,
    correlationTokenField: 'last_mut_id',
    readOnlyCredentialRef: 'same',
    writeCredentialRef: 'same',
    applyExternalMutation: async () => ({ status: 'acked' }),
    readOnlyProbe: async () => ({ status: 'correlation_present' }),
  });
  assert.equal(sameCred.ok, false);
  if (!sameCred.ok) assert.equal(sameCred.error.code, 'UNAUTHORIZED');
});

test('I3 & I8: rejects multiple external mutations and silent no-op delete_link', () => {
  const fakeDelete = validatePlanEffects(
    [{ kind: 'delete_link', linkName: 'customerOrders', fromId: 'C1', toId: 'O1' }],
    'local_only',
  );
  assert.equal(fakeDelete.ok, false);
  if (!fakeDelete.ok) assert.equal(fakeDelete.error.code, 'UNIMPLEMENTED_EFFECT');

  const twoExt = validatePlanEffects(
    [
      { kind: 'modify_source', entityType: 'Order', entityId: 'O1', changes: { status: 'cancelled' } },
      { kind: 'create_source', entityType: 'Order', entityId: 'O2', data: { status: 'pending' } },
    ],
    'idempotent',
  );
  assert.equal(twoExt.ok, false);
  if (!twoExt.ok) assert.equal(twoExt.error.code, 'MULTIPLE_EXTERNAL_MUTATIONS_FORBIDDEN');
});

test('I8 / ADR-0003: exportContractIr blocks opaque closures without --allow-lossy and never fakes verified:true', () => {
  const actionWithClosure: ActionTypeDef = {
    actionName: 'cancelOrder',
    targetType: 'Order',
    targetParam: 'orderId',
    adapterTier: 'reconcilable_read_after_write',
    impact: 'high',
    requiredRoles: ['ops'],
    params: {
      orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    },
    preconditions: [
      { id: 'not_shipped', description: 'Cannot cancel shipped order', evaluate: () => undefined },
    ],
    planEffects: () => [],
  };

  const blocked = exportContractIr({
    objectTypes: [ORDER_DEF],
    linkTypes: [],
    actionTypes: [actionWithClosure],
    allowLossy: false,
  });
  assert.equal(blocked.ok, false);
  if (!blocked.ok) assert.equal(blocked.error.code, 'LOSSY_EXPORT_REQUIRES_FLAG');

  const allowed = exportContractIr({
    objectTypes: [ORDER_DEF],
    linkTypes: [],
    actionTypes: [actionWithClosure],
    allowLossy: true,
  });
  assert.equal(allowed.ok, true);
  if (allowed.ok) {
    assert.equal(allowed.value.lossReport.verified, false);
    assert.equal(allowed.value.lossReport.silentlyDroppedRules, 0);
    assert.equal(allowed.value.lossReport.totalOpaqueClosures, 1);
    assert.equal(allowed.value.lossReport.actions[0]?.opaqueMarkers[0]?.reason, 'opaque_unverified_rule');
    assert.match(allowed.value.sqlDdl, /CHECK \("status" IN \('pending', 'cancelled'\)\)/);
  }
});

test('ADR-0001: assertStorableJson rejects NaN, Date, Map, BigInt, undefined', () => {
  assert.throws(() => assertStorableJson({ a: Number.NaN }));
  assert.throws(() => assertStorableJson({ a: new Date() }));
  assert.throws(() => assertStorableJson({ a: new Map() }));
  assert.throws(() => assertStorableJson({ a: BigInt(10) }));
  assert.throws(() => assertStorableJson({ a: undefined }));
  assert.deepEqual(assertStorableJson({ ok: true, n: 42, s: 'hello' }), { ok: true, n: 42, s: 'hello' });
});
