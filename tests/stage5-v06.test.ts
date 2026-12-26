import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken } from '../src/policy/token.js';
import { loadDomainBundleFromPath } from '../src/loader.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgOntologyGraph } from '../src/ontology/graph.js';
import { PgPipelineEngine } from '../src/pipelines/index.js';
import { PgSavedViewsStore } from '../src/views/index.js';
import { scaffoldStarterBundle } from '../src/scaffold/index.js';
import { createVisraHttpHandler } from '../src/main.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'stage5-test-signing-key-minimum-32-chars-ok!!';

const EU_TOKEN: DelegatedToken = {
  tokenId: 'tok_v06_eu',
  actorId: 'human:eu-ops',
  callerChain: ['human:eu-ops'],
  roles: ['ops', 'visra_operator'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const US_TOKEN: DelegatedToken = {
  tokenId: 'tok_v06_us',
  actorId: 'human:us-ops',
  callerChain: ['human:us-ops'],
  roles: ['ops'],
  attributes: { region: 'US', classification: 'PUBLIC' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const sharedPolicies = {
  getPolicy: () => ({
    kind: 'and' as const,
    clauses: [
      { kind: 'eq_attr' as const, column: 'region', principalAttr: 'region' },
      { kind: 'eq_attr' as const, column: 'classification', principalAttr: 'classification' },
    ],
  }),
};

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'visra_v06_src',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const NOOP_ACTION: ActionTypeDef = {
  actionName: 'tagOrder',
  targetType: 'Order',
  targetParam: 'orderId',
  adapterTier: 'local_only',
  impact: 'low',
  requiredRoles: ['ops'],
  params: {
    orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
  preconditions: [],
  planEffects: () => [],
};

test('scaffoldStarterBundle generates a valid ESM bundle that passes fail-closed loader validation', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-init-'));
  try {
    const out = await scaffoldStarterBundle(tmpDir);
    assert.equal(out.ok, true);
    if (!out.ok) return;
    assert.equal(out.value.files.length, 3);

    // Refuses to overwrite existing files.
    const dup = await scaffoldStarterBundle(tmpDir);
    assert.equal(dup.ok, false);

    // Generated bundle.mjs passes fail-closed loadDomainBundleFromPath().
    const loaded = await loadDomainBundleFromPath(path.join(tmpDir, 'bundle.mjs'));
    assert.equal(loaded.ok, true);
    if (loaded.ok) {
      assert.equal(loaded.value.name, 'my-visra-domain');
      assert.ok(loaded.value.objectTypes.has('WorkItem'));
      assert.ok(loaded.value.actionTypes.has('assignWorkItem'));
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test(
  'Live PostgreSQL 17 v0.6.0: postgres source connector, internal table block, saved views CRUD + visibility isolation, HTTP routes',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);
    let server: http.Server | undefined;

    try {
      await writePool.query('DROP TABLE IF EXISTS "ext_shipments_v06", "ds_v06_shipments_snap", "visra_v06_src"');
      await writePool.query(
        'TRUNCATE "visra_saved_views", "visra_lineage_edges", "visra_pipeline_runs", "visra_pipelines", "visra_datasets", "visra_data_sources", "visra_links", "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_revoked_tokens"',
      );
      await writePool.query(`
        CREATE TABLE "ext_shipments_v06" (
          "shipment_id" TEXT PRIMARY KEY,
          "carrier" TEXT NOT NULL,
          "weight_kg" INTEGER NOT NULL
        );
        INSERT INTO "ext_shipments_v06" VALUES ('S-1', 'DHL', 12), ('S-2', 'UPS', 25);
        CREATE TABLE "visra_v06_src" (
          "order_id" TEXT PRIMARY KEY,
          "status" TEXT NOT NULL,
          "region" TEXT NOT NULL,
          "classification" TEXT NOT NULL
        );
      `);
      await writePool.query('GRANT SELECT ON "ext_shipments_v06", "visra_v06_src" TO visra_ro');

      const ledger = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['tagOrder', NOOP_ACTION]]),
        adapters: new Map(),
        policies: sharedPolicies,
        sourceReader: {
          getRow: async (_t: string, id: string): Promise<Readonly<Record<string, JsonValue>> | undefined> => {
            const r = await roPool.query('SELECT * FROM "visra_v06_src" WHERE "order_id" = $1', [id]);
            return r.rows[0] as Readonly<Record<string, JsonValue>> | undefined;
          },
        },
      });
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const graph = new PgOntologyGraph({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const pipelines = new PgPipelineEngine({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const views = new PgSavedViewsStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });

      server = http.createServer(
        createVisraHttpHandler({
          ledger,
          staging,
          graph,
          pipelines,
          views,
          objectTypes: new Map([['Order', ORDER_DEF]]),
          actionTypes: new Map([['tagOrder', NOOP_ACTION]]),
          policies: sharedPolicies,
          signingKey: SIGNING_KEY,
          revocation: ledger.getRevocationStore(),
        }),
      );
      await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const euTok = signDelegatedToken(EU_TOKEN, SIGNING_KEY);
      const usTok = signDelegatedToken(US_TOKEN, SIGNING_KEY);
      assert.ok(euTok.ok && usTok.ok);
      const euHdr = { authorization: `Bearer ${euTok.value}`, 'content-type': 'application/json' };
      const usHdr = { authorization: `Bearer ${usTok.value}`, 'content-type': 'application/json' };
      const euMark = { region: 'EU', classification: 'RESTRICTED' };

      // 1. Schema advertises v0.6.0 + views feature.
      const schemaJson = (await (await fetch(`${base}/api/v1/schema`, { headers: euHdr })).json()) as {
        value: { version: string; features: { views: boolean } };
      };
      assert.equal(schemaJson.value.version, '1.0.0');
      assert.equal(schemaJson.value.features.views, true);

      // 2. Postgres source connector blocks internal visra_* tables!
      const blockedInternal = await fetch(`${base}/api/v1/connectors/postgres`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({
          datasetName: 'leak_attempt',
          sourceTable: 'visra_revoked_tokens',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(blockedInternal.status, 403);

      // 3. Postgres source connector snapshots public table cleanly via visra_ro + records lineage.
      const snapRes = await fetch(`${base}/api/v1/connectors/postgres`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({
          datasetName: 'v06_shipments_snap',
          sourceTable: 'ext_shipments_v06',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(snapRes.status, 201);
      const snapJson = (await snapRes.json()) as { value: { rowCount: number; backingTable: string } };
      assert.equal(snapJson.value.rowCount, 2);
      assert.equal(snapJson.value.backingTable, 'ds_v06_shipments_snap');
      const roCount = await roPool.query<{ c: string | number }>('SELECT COUNT(*) AS c FROM "ds_v06_shipments_snap"');
      assert.equal(Number(roCount.rows[0]?.c), 2);

      // EU sees postgres lineage edge; US does not.
      const euLin = (await (await fetch(`${base}/api/v1/lineage`, { headers: euHdr })).json()) as { value: { edges: unknown[] } };
      const usLin = (await (await fetch(`${base}/api/v1/lineage`, { headers: usHdr })).json()) as { value: { edges: unknown[] } };
      assert.equal(euLin.value.edges.length, 1);
      assert.equal(usLin.value.edges.length, 0);

      // 4. Saved Views CRUD + cross-tenant masking + real delete.
      const createViewRes = await fetch(`${base}/api/v1/views`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({
          name: 'EU Pending Orders',
          kind: 'explorer',
          config: { objectType: 'Order', field: 'status', op: 'eq', value: 'pending', limit: 25 },
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(createViewRes.status, 201);
      const viewId = ((await createViewRes.json()) as { value: { viewId: string } }).value.viewId;

      const euViews = (await (await fetch(`${base}/api/v1/views?kind=explorer`, { headers: euHdr })).json()) as { value: unknown[] };
      const usViews = (await (await fetch(`${base}/api/v1/views?kind=explorer`, { headers: usHdr })).json()) as { value: unknown[] };
      assert.equal(euViews.value.length, 1);
      assert.equal(usViews.value.length, 0);

      // US caller cannot delete EU saved view (masked 404).
      assert.equal((await fetch(`${base}/api/v1/views/${viewId}`, { method: 'DELETE', headers: usHdr })).status, 404);
      // EU deletes permanently; repeat delete returns 404.
      assert.equal((await fetch(`${base}/api/v1/views/${viewId}`, { method: 'DELETE', headers: euHdr })).status, 200);
      assert.equal((await fetch(`${base}/api/v1/views/${viewId}`, { method: 'DELETE', headers: euHdr })).status, 404);
    } finally {
      if (server) await new Promise<void>((r) => server!.close(() => r()));
      await writePool.end();
      await roPool.end();
    }
  },
);
