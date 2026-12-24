import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken } from '../src/policy/token.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgOntologyGraph } from '../src/ontology/graph.js';
import { parseCsvRecords, PgPipelineEngine, validateSafePipelineSql } from '../src/pipelines/index.js';
import { createVisraHttpHandler } from '../src/main.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'stage2-test-signing-key-minimum-32-chars-ok!!';

const EU_TOKEN: DelegatedToken = {
  tokenId: 'tok_s2_eu',
  actorId: 'user:eu-ops',
  callerChain: ['user:eu-ops'],
  roles: ['ops'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const US_TOKEN: DelegatedToken = {
  tokenId: 'tok_s2_us',
  actorId: 'user:us-ops',
  callerChain: ['user:us-ops'],
  roles: ['ops'],
  attributes: { region: 'US', classification: 'PUBLIC' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const CLEAN_ENV = {
  touchedUntrustedFreeText: false,
  touchedExternalDocs: false,
  isAgentCaller: false,
  taintSources: [],
} as const;

const RACE_ORDER_DEF: ObjectTypeDef = {
  typeName: 'RaceOrder',
  primaryKey: 'order_id',
  backingTable: 'visra_race_orders',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const RACE_CANCEL_ACTION: ActionTypeDef = {
  actionName: 'cancelRaceOrder',
  targetType: 'RaceOrder',
  targetParam: 'orderId',
  adapterTier: 'human_gated_non_idempotent',
  impact: 'high',
  requiredRoles: ['ops'],
  params: {
    orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
  preconditions: [],
  planEffects: ({ target }) => [
    { kind: 'modify_source', entityType: 'RaceOrder', entityId: String(target['order_id']), changes: { status: 'cancelled' } },
  ],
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

test('parseCsvRecords handles RFC-4180 quotes, commas, newlines, BOM, and rejects bad CSV', () => {
  const valid = parseCsvRecords(
    '\uFEFFOrder ID,Notes,Amount\r\n"A-1","hello, ""world""\nline2",42\n"A-2","plain",99\n',
  );
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.deepEqual(valid.value.headers, ['order_id', 'notes', 'amount']);
    assert.equal(valid.value.rows.length, 2);
    assert.equal(valid.value.rows[0]?.[1], 'hello, "world"\nline2');
  }

  assert.equal(parseCsvRecords('a,b\n1\n').ok, false); // bad row width
  assert.equal(parseCsvRecords('a,A\n1,2\n').ok, false); // duplicate slug header
  assert.equal(parseCsvRecords('a,b\n"unterminated,2\n').ok, false);
  assert.equal(parseCsvRecords('   \n').ok, false);
});

test('validateSafePipelineSql enforces read-only allowlisted SELECT/WITH without DDL/DML or bypasses', () => {
  const allowed = new Set(['ds_s2_orders', 'ds_s2_customers']);

  const okJoin = validateSafePipelineSql(
    'SELECT o.order_id, c.tier FROM ds_s2_orders o JOIN ds_s2_customers c ON o.cust_id = c.cust_id GROUP BY o.order_id, c.tier',
    allowed,
  );
  assert.equal(okJoin.ok, true);

  assert.equal(validateSafePipelineSql('DELETE FROM ds_s2_orders', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT * FROM ds_s2_orders; DROP TABLE ds_s2_orders', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT * FROM ds_s2_orders -- comment', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT pg_read_file(\'/etc/passwd\') FROM ds_s2_orders', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT pg_sleep(5) FROM ds_s2_orders', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT * FROM visra_action_journal', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT * FROM ds_s2_orders, visra_action_journal', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT * FROM pg_catalog.pg_tables', allowed).ok, false);
  assert.equal(validateSafePipelineSql('SELECT 1', allowed).ok, false);
});

test(
  'Live PostgreSQL 17 Stage 2: Ontology Graph, Connectors, Safe SQL Pipelines, Lineage, HTTP, and 12-way write-fence race',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);
    let mockServer: http.Server | undefined;
    let visraServer: http.Server | undefined;

    try {
      await writePool.query(
        'DROP TABLE IF EXISTS "visra_race_orders", "ds_s2_orders_eu", "ds_s2_orders_us", "ds_s2_orders_rest", "ds_s2_orders_eu_summary", "ds_s2_http_items"',
      );
      await writePool.query(
        'TRUNCATE "visra_lineage_edges", "visra_pipeline_runs", "visra_pipelines", "visra_datasets", "visra_data_sources", "visra_links", "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_revoked_tokens"',
      );

      // 1. PgOntologyGraph: createLink, real deleteLink, forward/reverse, bounded visibility-scoped BFS.
      const graph = new PgOntologyGraph({
        writePool: txWrite,
        readOnlyPool: roPool,
        policies: sharedPolicies,
      });

      const euMark = { region: 'EU', classification: 'RESTRICTED' };
      const usMark = { region: 'US', classification: 'PUBLIC' };

      // US caller cannot create link with EU markings.
      const badCreate = await graph.createLink({
        linkName: 'ships_via',
        fromType: 'Order',
        fromId: 'EU-1',
        toType: 'Carrier',
        toId: 'C-EU',
        visibilityMarkings: euMark,
        token: US_TOKEN,
      });
      assert.equal(badCreate.ok, false);

      assert.equal(
        (await graph.createLink({ linkName: 'ships_via', fromType: 'Order', fromId: 'EU-1', toType: 'Carrier', toId: 'HUB-1', visibilityMarkings: euMark, token: EU_TOKEN })).ok,
        true,
      );
      assert.equal(
        (await graph.createLink({ linkName: 'ships_via', fromType: 'Carrier', fromId: 'HUB-1', toType: 'Warehouse', toId: 'WH-EU', visibilityMarkings: euMark, token: EU_TOKEN })).ok,
        true,
      );
      assert.equal(
        (await graph.createLink({ linkName: 'ships_via', fromType: 'Order', fromId: 'US-1', toType: 'Carrier', toId: 'HUB-1', visibilityMarkings: usMark, token: US_TOKEN })).ok,
        true,
      );

      // Forward & reverse single-hop respect visibility.
      const euFwd = await graph.traverseSingleHop({
        entityType: 'Order',
        entityId: 'EU-1',
        linkName: 'ships_via',
        direction: 'forward',
        token: EU_TOKEN,
      });
      assert.equal(euFwd.ok, true);
      if (euFwd.ok) assert.equal(euFwd.value.length, 1);

      const usRev = await graph.traverseSingleHop({
        entityType: 'Carrier',
        entityId: 'HUB-1',
        linkName: 'ships_via',
        direction: 'reverse',
        token: US_TOKEN,
        limit: 1,
      });
      assert.equal(usRev.ok, true);
      if (usRev.ok) {
        // Hidden EU-1 sorts before US-1 alphabetically, verifying hidden links do not crowd out US-1!
        assert.equal(usRev.value.length, 1);
        assert.equal(usRev.value[0]?.fromId, 'US-1');
      }

      // Multi-hop BFS: US starting at US-1 reaches HUB-1 (US link) and MUST NOT traverse into EU-1 or WH-EU!
      const usBfs = await graph.bfsTraverse({
        startType: 'Order',
        startId: 'US-1',
        maxDepth: 3,
        maxNodes: 50,
        token: US_TOKEN,
      });
      assert.equal(usBfs.ok, true);
      if (usBfs.ok) {
        const ids = usBfs.value.nodes.map((n) => n.entityId).sort();
        assert.deepEqual(ids, ['HUB-1', 'US-1']);
        assert.equal(usBfs.value.edges.length, 1);
      }

      // EU starting at EU-1 reaches HUB-1 -> WH-EU (depth 2).
      const euBfs = await graph.bfsTraverse({
        startType: 'Order',
        startId: 'EU-1',
        maxDepth: 3,
        maxNodes: 50,
        token: EU_TOKEN,
      });
      assert.equal(euBfs.ok, true);
      if (euBfs.ok) {
        const ids = euBfs.value.nodes.map((n) => n.entityId).sort();
        assert.deepEqual(ids, ['EU-1', 'HUB-1', 'WH-EU']);
        assert.equal(euBfs.value.edges.length, 2);
      }

      // Depth / node caps enforced.
      const badDepth = await graph.bfsTraverse({ startType: 'Order', startId: 'EU-1', maxDepth: 9, token: EU_TOKEN });
      assert.equal(badDepth.ok, false);
      if (!badDepth.ok) assert.equal(badDepth.error.code, 'QUERY_LIMIT_EXCEEDED');

      // Real deleteLink(): US cannot delete EU link; EU deletes it permanently; second delete returns TARGET_NOT_FOUND.
      const usDel = await graph.deleteLink({
        linkName: 'ships_via',
        fromType: 'Carrier',
        fromId: 'HUB-1',
        toType: 'Warehouse',
        toId: 'WH-EU',
        token: US_TOKEN,
      });
      assert.equal(usDel.ok, false);
      if (!usDel.ok) assert.equal(usDel.error.code, 'TARGET_NOT_FOUND');

      const euDel = await graph.deleteLink({
        linkName: 'ships_via',
        fromType: 'Carrier',
        fromId: 'HUB-1',
        toType: 'Warehouse',
        toId: 'WH-EU',
        token: EU_TOKEN,
      });
      assert.equal(euDel.ok, true);

      const euDelAgain = await graph.deleteLink({
        linkName: 'ships_via',
        fromType: 'Carrier',
        fromId: 'HUB-1',
        toType: 'Warehouse',
        toId: 'WH-EU',
        token: EU_TOKEN,
      });
      assert.equal(euDelAgain.ok, false);
      if (!euDelAgain.ok) assert.equal(euDelAgain.error.code, 'TARGET_NOT_FOUND');

      // 2. PgPipelineEngine: CSV connector, SSRF-guarded REST JSON connector, SQL pipeline & lineage visibility.
      const pipelines = new PgPipelineEngine({
        writePool: txWrite,
        readOnlyPool: roPool,
        policies: sharedPolicies,
      });

      const csvEu = await pipelines.ingestCsv({
        datasetName: 's2_orders_eu',
        csvText: 'order_id,status,amount\nEU-1,pending,100\nEU-2,shipped,250\nEU-3,pending,50\n',
        visibilityMarkings: euMark,
        token: EU_TOKEN,
      });
      assert.equal(csvEu.ok, true);
      if (!csvEu.ok) return;
      assert.equal(csvEu.value.backingTable, 'ds_s2_orders_eu');
      assert.equal(csvEu.value.rowCount, 3);

      // visra_ro can SELECT the materialized dataset table.
      const roRows = await roPool.query('SELECT COUNT(*) AS c FROM "ds_s2_orders_eu"');
      assert.equal(Number(roRows.rows[0]?.['c']), 3);

      // US caller cannot overwrite EU dataset!
      const crossOverwrite = await pipelines.ingestCsv({
        datasetName: 's2_orders_eu',
        csvText: 'order_id\nhacked\n',
        visibilityMarkings: usMark,
        token: US_TOKEN,
      });
      assert.equal(crossOverwrite.ok, false);
      if (!crossOverwrite.ok) assert.equal(crossOverwrite.error.code, 'FORBIDDEN');

      // Real local mock REST server for SSRF-guarded ingestRestJson test.
      mockServer = http.createServer((req, res) => {
        if (req.url === '/redirect') {
          res.writeHead(302, { location: 'http://127.0.0.1:9/internal' });
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ order_id: 'R-1', state: 'ok' }, { order_id: 'R-2', state: 'ok' }]));
      });
      await new Promise<void>((resolve) => mockServer!.listen(0, '127.0.0.1', () => resolve()));
      const addr = mockServer.address();
      assert.ok(addr && typeof addr === 'object');
      const mockOrigin = `http://127.0.0.1:${addr.port}`;

      // Non-allowlisted origin rejected.
      const blockedOrigin = await pipelines.ingestRestJson({
        datasetName: 's2_orders_rest',
        url: `${mockOrigin}/orders`,
        allowedOrigins: [],
        visibilityMarkings: usMark,
        token: US_TOKEN,
      });
      assert.equal(blockedOrigin.ok, false);
      if (!blockedOrigin.ok) assert.equal(blockedOrigin.error.code, 'FORBIDDEN');

      // Redirect rejected (prevents SSRF redirect bypass).
      const blockedRedir = await pipelines.ingestRestJson({
        datasetName: 's2_orders_rest',
        url: `${mockOrigin}/redirect`,
        allowedOrigins: [mockOrigin],
        visibilityMarkings: usMark,
        token: US_TOKEN,
      });
      assert.equal(blockedRedir.ok, false);

      // Allowlisted origin succeeds.
      const restOk = await pipelines.ingestRestJson({
        datasetName: 's2_orders_rest',
        url: `${mockOrigin}/orders`,
        allowedOrigins: [mockOrigin],
        visibilityMarkings: usMark,
        token: US_TOKEN,
      });
      assert.equal(restOk.ok, true);
      if (restOk.ok) assert.equal(restOk.value.rowCount, 2);

      // Pipeline creation + execution + lineage DAG isolation.
      const createdPip = await pipelines.createPipeline({
        name: 'eu_status_summary',
        inputDatasets: ['s2_orders_eu'],
        outputDatasetName: 's2_orders_eu_summary',
        selectSql: 'SELECT status, COUNT(*) AS cnt FROM ds_s2_orders_eu GROUP BY status ORDER BY status',
        visibilityMarkings: euMark,
        token: EU_TOKEN,
      });
      assert.equal(createdPip.ok, true);
      if (!createdPip.ok) return;

      // US caller cannot run EU pipeline (masked TARGET_NOT_FOUND).
      const usRun = await pipelines.runPipeline({ pipelineId: createdPip.value.pipelineId, token: US_TOKEN });
      assert.equal(usRun.ok, false);
      if (!usRun.ok) assert.equal(usRun.error.code, 'TARGET_NOT_FOUND');

      const euRun = await pipelines.runPipeline({ pipelineId: createdPip.value.pipelineId, token: EU_TOKEN });
      assert.equal(euRun.ok, true);
      if (!euRun.ok) return;
      assert.equal(euRun.value.status, 'SUCCEEDED');
      assert.equal(euRun.value.rowsWritten, 2);

      const summaryRows = await roPool.query<{ status: string; cnt: string | number }>(
        'SELECT status, cnt FROM "ds_s2_orders_eu_summary" ORDER BY status',
      );
      assert.deepEqual(
        summaryRows.rows.map((r) => [r.status, Number(r.cnt)]),
        [['pending', 2], ['shipped', 1]],
      );

      // Lineage DAG: EU sees source -> dataset -> pipeline -> dataset (3 edges); US only sees US REST edge (1 edge).
      const euLineage = await pipelines.getLineageGraph(EU_TOKEN);
      assert.equal(euLineage.edges.length, 3);
      const usLineage = await pipelines.getLineageGraph(US_TOKEN);
      assert.equal(usLineage.edges.length, 1);
      assert.equal(usLineage.edges[0]?.relation, 'ingests');

      // 3. 12-way parallel multi-writer race test on real PostgreSQL 17!
      await writePool.query(`
        CREATE TABLE "visra_race_orders" (
          "order_id" TEXT PRIMARY KEY,
          "status" TEXT NOT NULL,
          "region" TEXT NOT NULL,
          "classification" TEXT NOT NULL
        );
        INSERT INTO "visra_race_orders" VALUES ('RACE-1', 'pending', 'EU', 'RESTRICTED');
      `);
      await writePool.query('GRANT SELECT ON "visra_race_orders" TO visra_ro');

      let raceExternalCalls = 0;
      const raceLedger = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['RaceOrder', RACE_ORDER_DEF]]),
        actionTypes: new Map([['cancelRaceOrder', RACE_CANCEL_ACTION]]),
        adapters: new Map([
          [
            'cancelRaceOrder',
            {
              adapterName: 'race_manual_erp',
              tier: 'human_gated_non_idempotent',
              supportsNativeCas: false,
              applyExternalMutation: async () => {
                raceExternalCalls += 1;
                await new Promise((r) => setTimeout(r, 40));
                return { status: 'timeout', message: 'ambiguous timeout under contention' };
              },
            },
          ],
        ]),
        policies: sharedPolicies,
        sourceReader: {
          getRow: async (_t: string, id: string): Promise<Readonly<Record<string, JsonValue>> | undefined> => {
            const r = await roPool.query('SELECT * FROM "visra_race_orders" WHERE "order_id" = $1', [id]);
            return r.rows[0] as Readonly<Record<string, JsonValue>> | undefined;
          },
        },
      });

      const contenders = Array.from({ length: 12 }, (_, idx) =>
        raceLedger.execute({
          actionName: 'cancelRaceOrder',
          idempotencyKey: `race_idem_${idx}`,
          params: { orderId: 'RACE-1' },
          token: EU_TOKEN,
          envelope: CLEAN_ENV,
        }),
      );
      const raceResults = await Promise.all(contenders);
      const winners = raceResults.filter((r) => r.ok && r.value.state === 'UNKNOWN_OUTCOME');
      const fenced = raceResults.filter((r) => !r.ok && r.error.code === 'ENTITY_WRITE_FENCED');

      assert.equal(raceExternalCalls, 1, 'Exactly one contender may dispatch externally');
      assert.equal(winners.length, 1, 'Exactly one contender should enter UNKNOWN_OUTCOME');
      assert.equal(fenced.length, 11, 'All other 11 contenders must be rejected with ENTITY_WRITE_FENCED');

      // 4. End-to-end HTTP check of Stage 2 routes via createVisraHttpHandler.
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const handler = createVisraHttpHandler({
        ledger: raceLedger,
        staging,
        graph,
        pipelines,
        connectorAllowedOrigins: [mockOrigin],
        objectTypes: new Map([['RaceOrder', RACE_ORDER_DEF]]),
        actionTypes: new Map([['cancelRaceOrder', RACE_CANCEL_ACTION]]),
        policies: sharedPolicies,
        signingKey: SIGNING_KEY,
        revocation: raceLedger.getRevocationStore(),
      });
      visraServer = http.createServer(handler);
      await new Promise<void>((resolve) => visraServer!.listen(0, '127.0.0.1', () => resolve()));
      const vAddr = visraServer.address();
      assert.ok(vAddr && typeof vAddr === 'object');
      const base = `http://127.0.0.1:${vAddr.port}`;
      const euSigned = signDelegatedToken(EU_TOKEN, SIGNING_KEY);
      assert.equal(euSigned.ok, true);
      if (!euSigned.ok) return;
      const authHeaders = {
        authorization: `Bearer ${euSigned.value}`,
        'content-type': 'application/json',
      };

      const linkPost = await fetch(`${base}/api/v1/ontology/links`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          linkName: 'billed_to',
          fromType: 'Order',
          fromId: 'H-1',
          toType: 'Account',
          toId: 'A-1',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(linkPost.status, 201);

      const linkGet = await fetch(`${base}/api/v1/ontology/objects/Order/H-1/links/billed_to?direction=forward`, {
        headers: authHeaders,
      });
      assert.equal(linkGet.status, 200);

      const csvPost = await fetch(`${base}/api/v1/connectors/csv`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          datasetName: 's2_http_items',
          csvText: 'id,label\n1,alpha\n',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(csvPost.status, 201);

      const dsList = await fetch(`${base}/api/v1/datasets`, { headers: authHeaders });
      assert.equal(dsList.status, 200);
      const dsBody = (await dsList.json()) as { value: { name: string }[] };
      assert.ok(dsBody.value.some((d) => d.name === 's2_http_items'));

      const linGet = await fetch(`${base}/api/v1/lineage`, { headers: authHeaders });
      assert.equal(linGet.status, 200);

      const linkDel = await fetch(`${base}/api/v1/ontology/links`, {
        method: 'DELETE',
        headers: authHeaders,
        body: JSON.stringify({
          linkName: 'billed_to',
          fromType: 'Order',
          fromId: 'H-1',
          toType: 'Account',
          toId: 'A-1',
        }),
      });
      assert.equal(linkDel.status, 200);
    } finally {
      if (visraServer) await new Promise<void>((r) => visraServer!.close(() => r()));
      if (mockServer) await new Promise<void>((r) => mockServer!.close(() => r()));
      await writePool.end();
      await roPool.end();
    }
  },
);
