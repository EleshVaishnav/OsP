import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken } from '../src/policy/token.js';
import { buildBoundedAggregateSql } from '../src/query/index.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgOntologyGraph } from '../src/ontology/graph.js';
import { PgPipelineEngine } from '../src/pipelines/index.js';
import { createVisraHttpHandler } from '../src/main.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'stage3-test-signing-key-minimum-32-chars-ok!!';

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'visra_s3_orders',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'shipped', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const UPDATE_ACTION: ActionTypeDef = {
  actionName: 'markShipped',
  targetType: 'Order',
  targetParam: 'orderId',
  adapterTier: 'idempotent',
  impact: 'low',
  requiredRoles: ['ops'],
  params: {
    orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
  preconditions: [],
  planEffects: ({ target }) => [
    { kind: 'modify_source', entityType: 'Order', entityId: String(target['order_id']), changes: { status: 'shipped' } },
  ],
};

const EU_TOKEN: DelegatedToken = {
  tokenId: 'tok_s3_eu',
  actorId: 'user:eu-ops',
  callerChain: ['user:eu-ops'],
  roles: ['ops'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const US_TOKEN: DelegatedToken = {
  tokenId: 'tok_s3_us',
  actorId: 'user:us-ops',
  callerChain: ['user:us-ops'],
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

test('buildBoundedAggregateSql enforces visibility pushdown before GROUP BY and validates identifiers', () => {
  const missingToken = buildBoundedAggregateSql(ORDER_DEF, sharedPolicies.getPolicy(), undefined, 'status');
  assert.equal(missingToken.ok, true);
  if (missingToken.ok) assert.match(missingToken.value.sql, /WHERE \(FALSE\)/);

  const badField = buildBoundedAggregateSql(ORDER_DEF, sharedPolicies.getPolicy(), EU_TOKEN, 'drop_table');
  assert.equal(badField.ok, false);
  if (!badField.ok) assert.equal(badField.error.code, 'INVALID_IDENTIFIER');

  const badCap = buildBoundedAggregateSql(ORDER_DEF, sharedPolicies.getPolicy(), EU_TOKEN, 'status', 99);
  assert.equal(badCap.ok, false);
  if (!badCap.ok) assert.equal(badCap.error.code, 'QUERY_LIMIT_EXCEEDED');

  const okAgg = buildBoundedAggregateSql(ORDER_DEF, sharedPolicies.getPolicy(), EU_TOKEN, 'status', 10);
  assert.equal(okAgg.ok, true);
  if (okAgg.ok) {
    assert.match(okAgg.value.sql, /WHERE \(\("region" = \$1\) AND \("classification" = \$2\)\) GROUP BY "status"/);
    assert.deepEqual(okAgg.value.params, ['EU', 'RESTRICTED', 10]);
  }
});

test('UI static assets obey zero-innerHTML and strict CSP rules', async () => {
  const html = await fs.readFile(path.resolve(process.cwd(), 'ui/index.html'), 'utf8');
  const rawJs = await fs.readFile(path.resolve(process.cwd(), 'ui/app.js'), 'utf8');
  const js = rawJs.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(js), false);
  assert.equal(/localStorage|sessionStorage|document\.cookie/i.test(js), false);
  assert.equal(/\.style\./.test(js), false, 'Inline JS style mutation blocked under strict CSP');
  const inlineScripts = Array.from(html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)).filter(
    (m) => (m[1] ?? '').trim().length > 0,
  );
  assert.equal(inlineScripts.length, 0, 'Inline script tags forbidden under strict CSP');
  assert.equal(/\sstyle=/.test(html), false, 'Inline style attributes forbidden under strict CSP');
});

test(
  'Live PostgreSQL 17 Stage 3 APIs: schema discovery, visibility-scoped aggregations, dataset preview, pipelines list/runs, UI CSP headers',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);
    let server: http.Server | undefined;

    try {
      await writePool.query('DROP TABLE IF EXISTS "visra_s3_orders", "ds_s3_eu_csv", "ds_s3_eu_agg"');
      await writePool.query(
        'TRUNCATE "visra_lineage_edges", "visra_pipeline_runs", "visra_pipelines", "visra_datasets", "visra_data_sources", "visra_links", "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_revoked_tokens"',
      );
      await writePool.query(`
        CREATE TABLE "visra_s3_orders" (
          "order_id" TEXT PRIMARY KEY,
          "status" TEXT NOT NULL,
          "region" TEXT NOT NULL,
          "classification" TEXT NOT NULL
        );
        INSERT INTO "visra_s3_orders" VALUES
          ('O-EU-1', 'pending', 'EU', 'RESTRICTED'),
          ('O-EU-2', 'pending', 'EU', 'RESTRICTED'),
          ('O-EU-3', 'shipped', 'EU', 'RESTRICTED'),
          ('O-US-1', 'shipped', 'US', 'PUBLIC');
      `);
      await writePool.query('GRANT SELECT ON "visra_s3_orders" TO visra_ro');

      const ledger = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['markShipped', UPDATE_ACTION]]),
        adapters: new Map([
          [
            'markShipped',
            {
              adapterName: 's3_mock',
              tier: 'idempotent',
              supportsNativeCas: false,
              applyExternalMutation: async () => ({ status: 'acked' }),
            },
          ],
        ]),
        policies: sharedPolicies,
        sourceReader: {
          getRow: async (_t: string, id: string): Promise<Readonly<Record<string, JsonValue>> | undefined> => {
            const r = await roPool.query('SELECT * FROM "visra_s3_orders" WHERE "order_id" = $1', [id]);
            return r.rows[0] as Readonly<Record<string, JsonValue>> | undefined;
          },
        },
      });
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const graph = new PgOntologyGraph({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const pipelines = new PgPipelineEngine({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });

      server = http.createServer(
        createVisraHttpHandler({
          ledger,
          staging,
          graph,
          pipelines,
          objectTypes: new Map([['Order', ORDER_DEF]]),
          actionTypes: new Map([['markShipped', UPDATE_ACTION]]),
          policies: sharedPolicies,
          signingKey: SIGNING_KEY,
          revocation: ledger.getRevocationStore(),
        }),
      );
      await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const base = `http://127.0.0.1:${addr.port}`;

      const euTok = signDelegatedToken(EU_TOKEN, SIGNING_KEY);
      const usTok = signDelegatedToken(US_TOKEN, SIGNING_KEY);
      assert.ok(euTok.ok && usTok.ok);
      const euHdr = { authorization: `Bearer ${euTok.value}`, 'content-type': 'application/json' };
      const usHdr = { authorization: `Bearer ${usTok.value}`, 'content-type': 'application/json' };

      // 1. UI served with strict CSP.
      const uiRes = await fetch(`${base}/ui`);
      assert.equal(uiRes.status, 200);
      assert.match(uiRes.headers.get('content-security-policy') ?? '', /script-src 'self'/);

      // 2. GET /api/v1/schema fail-closed without token, works with token.
      assert.equal((await fetch(`${base}/api/v1/schema`)).status, 401);
      const schemaRes = await fetch(`${base}/api/v1/schema`, { headers: euHdr });
      assert.equal(schemaRes.status, 200);
      const schemaJson = (await schemaRes.json()) as {
        value: { version: string; actor: { actorId: string }; objectTypes: { typeName: string }[]; actionTypes: { actionName: string }[] };
      };
      assert.equal(schemaJson.value.version, '1.0.0');
      assert.equal(schemaJson.value.actor.actorId, 'user:eu-ops');
      assert.equal(schemaJson.value.objectTypes[0]?.typeName, 'Order');
      assert.equal(schemaJson.value.actionTypes[0]?.actionName, 'markShipped');

      // 3. POST /api/v1/objects/Order/aggregate counts strictly visible rows.
      const euAggRes = await fetch(`${base}/api/v1/objects/Order/aggregate`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({ groupBy: 'status' }),
      });
      assert.equal(euAggRes.status, 200);
      const euAgg = (await euAggRes.json()) as { value: { totalVisibleCount: number; buckets: { bucket: string; count: number }[] } };
      assert.equal(euAgg.value.totalVisibleCount, 3);
      assert.deepEqual(euAgg.value.buckets, [{ bucket: 'pending', count: 2 }, { bucket: 'shipped', count: 1 }]);

      const usAggRes = await fetch(`${base}/api/v1/objects/Order/aggregate`, {
        method: 'POST',
        headers: usHdr,
        body: JSON.stringify({ groupBy: 'status' }),
      });
      const usAgg = (await usAggRes.json()) as { value: { totalVisibleCount: number; buckets: { bucket: string; count: number }[] } };
      assert.equal(usAgg.value.totalVisibleCount, 1);
      assert.deepEqual(usAgg.value.buckets, [{ bucket: 'shipped', count: 1 }]);

      // 4. Datasets preview/aggregate & pipelines list/runs respect visibility markings.
      const euMark = { region: 'EU', classification: 'RESTRICTED' };
      const ingest = await fetch(`${base}/api/v1/connectors/csv`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({
          datasetName: 's3_eu_csv',
          csvText: 'id,lane\n1,north\n2,north\n3,south\n',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(ingest.status, 201);

      const euPreview = await fetch(`${base}/api/v1/datasets/s3_eu_csv/rows?limit=10`, { headers: euHdr });
      assert.equal(euPreview.status, 200);
      assert.equal(((await euPreview.json()) as { value: { rows: unknown[] } }).value.rows.length, 3);

      // US caller cannot preview or aggregate EU dataset (masked 404).
      assert.equal((await fetch(`${base}/api/v1/datasets/s3_eu_csv/rows`, { headers: usHdr })).status, 404);
      const usDsAgg = await fetch(`${base}/api/v1/datasets/s3_eu_csv/aggregate`, {
        method: 'POST',
        headers: usHdr,
        body: JSON.stringify({ groupBy: 'lane' }),
      });
      assert.equal(usDsAgg.status, 404);

      const euDsAgg = await fetch(`${base}/api/v1/datasets/s3_eu_csv/aggregate`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({ groupBy: 'lane' }),
      });
      assert.equal(euDsAgg.status, 200);
      assert.deepEqual(
        ((await euDsAgg.json()) as { value: { buckets: { bucket: string; count: number }[] } }).value.buckets,
        [{ bucket: 'north', count: 2 }, { bucket: 'south', count: 1 }],
      );

      const pipCreate = await fetch(`${base}/api/v1/pipelines`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({
          name: 's3_lane_summary',
          inputDatasets: ['s3_eu_csv'],
          outputDatasetName: 's3_eu_agg',
          selectSql: 'SELECT lane, COUNT(*) AS cnt FROM ds_s3_eu_csv GROUP BY lane',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(pipCreate.status, 201);
      const pipId = ((await pipCreate.json()) as { value: { pipelineId: string } }).value.pipelineId;
      assert.equal((await fetch(`${base}/api/v1/pipelines/${pipId}/run`, { method: 'POST', headers: euHdr })).status, 200);

      const euPips = (await (await fetch(`${base}/api/v1/pipelines`, { headers: euHdr })).json()) as { value: unknown[] };
      const usPips = (await (await fetch(`${base}/api/v1/pipelines`, { headers: usHdr })).json()) as { value: unknown[] };
      assert.equal(euPips.value.length, 1);
      assert.equal(usPips.value.length, 0);

      const euRuns = (await (await fetch(`${base}/api/v1/pipeline-runs`, { headers: euHdr })).json()) as { value: { status: string }[] };
      const usRuns = (await (await fetch(`${base}/api/v1/pipeline-runs`, { headers: usHdr })).json()) as { value: unknown[] };
      assert.equal(euRuns.value[0]?.status, 'SUCCEEDED');
      assert.equal(usRuns.value.length, 0);
    } finally {
      if (server) await new Promise<void>((r) => server!.close(() => r()));
      await writePool.end();
      await roPool.end();
    }
  },
);
