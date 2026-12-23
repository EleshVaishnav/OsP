import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { ActionTypeDef, ObjectTypeDef } from '../src/contract/index.js';
import {
  loadDomainBundleFromPath,
  validateDomainBundle,
  type VisraDomainBundle,
} from '../src/loader.js';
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
  ],
};

function makeValidBundle(): VisraDomainBundle {
  return {
    name: 'orders-prod',
    objectTypes: [ORDER_DEF],
    linkTypes: [],
    actionTypes: [CANCEL_ACTION],
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    adapters: new Map([
      [
        'cancelOrder',
        {
          adapterName: 'erp_manual',
          tier: 'human_gated_non_idempotent',
          supportsNativeCas: false,
          applyExternalMutation: async () => ({ status: 'acked' }),
        },
      ],
    ]),
    createSourceReader: () => ({ getRow: async () => undefined }),
  };
}

test('validateDomainBundle fails closed on empty types, bad PK, empty roles, missing/mismatched adapter', () => {
  assert.equal(validateDomainBundle({ ...makeValidBundle(), objectTypes: [] }).ok, false);

  assert.equal(
    validateDomainBundle({
      ...makeValidBundle(),
      objectTypes: [{ ...ORDER_DEF, primaryKey: 'does_not_exist' }],
    }).ok,
    false,
  );

  assert.equal(
    validateDomainBundle({
      ...makeValidBundle(),
      actionTypes: [{ ...CANCEL_ACTION, requiredRoles: [] }],
    }).ok,
    false,
  );

  assert.equal(
    validateDomainBundle({
      ...makeValidBundle(),
      adapters: new Map(),
    }).ok,
    false,
  );

  assert.equal(
    validateDomainBundle({
      ...makeValidBundle(),
      adapters: new Map([
        [
          'cancelOrder',
          {
            adapterName: 'wrong_tier',
            tier: 'idempotent',
            supportsNativeCas: true,
            applyExternalMutation: async () => ({ status: 'acked' }),
          },
        ],
      ]),
    }).ok,
    false,
  );
});

test('loadDomainBundleFromPath dynamically imports and validates a real ESM contract module', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-bundle-'));
  const modPath = path.join(dir, 'bundle.mjs');
  try {
    await fs.writeFile(
      modPath,
      `
export function createDomainBundle() {
  return {
    name: 'dynamic-orders',
    objectTypes: [${JSON.stringify(ORDER_DEF)}],
    linkTypes: [],
    actionTypes: [{
      actionName: 'cancelOrder',
      targetType: 'Order',
      targetParam: 'orderId',
      adapterTier: 'idempotent',
      impact: 'high',
      requiredRoles: ['ops'],
      params: {
        orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true }
      },
      preconditions: [],
      planEffects: ({ target }) => [{ kind: 'modify_source', entityType: 'Order', entityId: String(target.order_id), changes: { status: 'cancelled' } }]
    }],
    policies: { getPolicy: () => ({ kind: 'eq_attr', column: 'region', principalAttr: 'region' }) },
    adapters: new Map([['cancelOrder', {
      adapterName: 'erp_idem',
      tier: 'idempotent',
      supportsNativeCas: true,
      applyExternalMutation: async () => ({ status: 'acked' })
    }]]),
    createSourceReader: () => ({ getRow: async () => undefined })
  };
}
`,
      'utf8',
    );

    const loaded = await loadDomainBundleFromPath(modPath);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    assert.equal(loaded.value.name, 'dynamic-orders');
    assert.equal(loaded.value.objectTypes.size, 1);
    assert.equal(loaded.value.actionTypes.size, 1);

    const ir = exportContractIr({
      objectTypes: Array.from(loaded.value.objectTypes.values()),
      linkTypes: loaded.value.linkTypes,
      actionTypes: Array.from(loaded.value.actionTypes.values()),
      allowLossy: false,
    });
    assert.equal(ir.ok, true);
    if (ir.ok) {
      assert.equal(ir.value.lossReport.verified, false);
      assert.equal(ir.value.lossReport.silentlyDroppedRules, 0);
      assert.match(ir.value.sqlDdl, /CREATE TABLE "orders"/);
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
