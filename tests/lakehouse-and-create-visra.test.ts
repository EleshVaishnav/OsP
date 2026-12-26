import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import pg from 'pg';
import type { ActionTypeDef, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { assertStrongSigningKey, signDelegatedToken } from '../src/policy/token.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgPipelineEngine } from '../src/pipelines/index.js';
import { loadDomainBundleFromPath } from '../src/loader.js';
import {
  DuckDbLakehouse,
  isValidParquetFileName,
  normalizeDuckDbValue,
  resolveLakehouseDirFromEnv,
  validateSafeLakehouseSql,
} from '../src/lakehouse/index.js';
import { createVisraHttpHandler } from '../src/main.js';

const execFileAsync = promisify(execFile);

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'v11-lakehouse-signing-key-minimum-32-chars-ok!';

const OPERATOR_TOKEN: DelegatedToken = {
  tokenId: 'tok_lh_op',
  actorId: 'human:lh-ops',
  callerChain: ['human:lh-ops'],
  roles: ['ops', 'visra_operator'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const VIEWER_TOKEN: DelegatedToken = {
  tokenId: 'tok_lh_viewer',
  actorId: 'human:lh-viewer',
  callerChain: ['human:lh-viewer'],
  roles: ['viewer'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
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
  backingTable: 'visra_lh_dummy',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const NOOP_ACTION: ActionTypeDef = {
  actionName: 'nop',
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

test('Lakehouse helpers: filename check, env resolution, and BigInt normalization', () => {
  assert.equal(isValidParquetFileName('shipments.parquet'), true);
  assert.equal(isValidParquetFileName('eu_2026-q4.v1.parquet'), true);
  assert.equal(isValidParquetFileName('../secret.parquet'), false);
  assert.equal(isValidParquetFileName('sub/file.parquet'), false);
  assert.equal(isValidParquetFileName('file.csv'), false);
  assert.equal(isValidParquetFileName('a\\b.parquet'), false);
  assert.equal(isValidParquetFileName('.hidden.parquet'), false);

  const empty = resolveLakehouseDirFromEnv({});
  assert.equal(empty.ok && empty.value === undefined, true);
  const resolved = resolveLakehouseDirFromEnv({ VISRA_LAKEHOUSE_DIR: './tmp-lake' });
  assert.equal(resolved.ok && typeof resolved.value === 'string' && path.isAbsolute(resolved.value), true);
  const nul = resolveLakehouseDirFromEnv({ VISRA_LAKEHOUSE_DIR: '/tmp/bad\0dir' });
  assert.equal(nul.ok, false);

  assert.equal(normalizeDuckDbValue(42n), 42);
  assert.equal(normalizeDuckDbValue(9007199254740993n), '9007199254740993');
  assert.equal(normalizeDuckDbValue(Number.NaN), null);
  assert.equal(normalizeDuckDbValue(new Uint8Array([65, 66])), 'QUI=');
  assert.deepEqual(normalizeDuckDbValue({ cnt: 3n, ok: true }), { cnt: 3, ok: true });
});

test('Lakehouse SQL validator blocks traversal, symlinks, DDL/DML, comments, semicolons, and remote URIs', async () => {
  const rootDir = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-lh-val-'));
  const outsideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-lh-out-'));
  try {
    const rootReal = await fs.realpath(rootDir);
    await fs.writeFile(path.join(rootReal, 'valid.parquet'), 'not-parsed-here');
    const outsideFile = path.join(outsideDir, 'escape.parquet');
    await fs.writeFile(outsideFile, 'secret');
    await fs.symlink(outsideFile, path.join(rootReal, 'escape_link.parquet'));

    const okRes = await validateSafeLakehouseSql(
      "SELECT COUNT(*) FROM read_parquet('valid.parquet')",
      rootReal,
    );
    assert.equal(okRes.ok, true);
    if (okRes.ok) {
      assert.equal(okRes.value.includes(path.join(rootReal, 'valid.parquet')), true);
    }

    const badCases = [
      "SELECT * FROM read_parquet('../secret.parquet')",
      "SELECT * FROM read_parquet('escape_link.parquet')",
      "SELECT * FROM read_parquet('/etc/passwd')",
      "SELECT * FROM read_parquet(['valid.parquet'])",
      "SELECT * FROM read_parquet('valid' || '.parquet')",
      "SELECT * FROM read_parquet('*.parquet')",
      "DROP TABLE foo",
      "COPY (SELECT 1) TO 'x.parquet'",
      "ATTACH '/tmp/x.db' AS x",
      "PRAGMA version",
      "INSTALL httpfs",
      "SELECT * FROM read_csv('a.csv')",
      "SELECT * FROM read_parquet('https://example.com/a.parquet')",
      "SELECT 1; SELECT 2",
      "SELECT 1 -- comment",
      "SELECT /* block */ 1",
      "SELECT * FROM duckdb_settings()",
    ];
    for (const bad of badCases) {
      const r = await validateSafeLakehouseSql(bad, rootReal);
      assert.equal(r.ok, false, `Expected validator to reject: ${bad}`);
    }
  } finally {
    await fs.rm(rootDir, { recursive: true, force: true });
    await fs.rm(outsideDir, { recursive: true, force: true });
  }
});

test('DuckDB + Parquet engine round-trips export, list, aggregation, CTE, and truncation cap', async (t) => {
  const rootDir = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-lh-live-'));
  try {
    const lake = new DuckDbLakehouse({ rootDir, maxRows: 2 });
    if (!(await lake.isAvailable())) {
      t.skip('@duckdb/node-api optional native binary not installed on this platform');
      return;
    }

    const status = await lake.getStatus();
    assert.equal(status.enabled, true);
    assert.equal(status.available, true);
    assert.equal(typeof status.engineVersion, 'string');

    const exp = await lake.exportRowsToParquet({
      fileName: 'shipments.parquet',
      headers: ['shipment_id', 'hub', 'qty', 'priority'],
      rows: [
        { shipment_id: 's1', hub: 'FRA', qty: 10, priority: true },
        { shipment_id: 's2', hub: 'FRA', qty: 15, priority: false },
        { shipment_id: 's3', hub: 'AMS', qty: 7, priority: true },
        { shipment_id: 's4', hub: 'CDG', qty: 4, priority: false },
      ],
    });
    assert.equal(exp.ok, true);
    if (exp.ok) {
      assert.equal(exp.value.rowCount, 4);
      assert.ok(exp.value.sizeBytes > 0);
    }

    const listed = await lake.listParquetFiles();
    assert.equal(listed.ok, true);
    if (listed.ok) {
      assert.equal(listed.value.length, 1);
      assert.equal(listed.value[0]?.fileName, 'shipments.parquet');
    }

    const agg = await lake.runQuery({
      sql: "WITH base AS (SELECT hub, qty FROM read_parquet('shipments.parquet')) SELECT hub, COUNT(*) AS cnt, SUM(qty) AS total_qty FROM base GROUP BY hub ORDER BY total_qty DESC",
      limit: 2,
    });
    assert.equal(agg.ok, true);
    if (agg.ok) {
      assert.equal(agg.value.rowCount, 2);
      assert.equal(agg.value.truncated, true);
      // Verify BigInt COUNT(*) was normalized to a JSON-safe number.
      assert.equal(typeof agg.value.rows[0]?.['cnt'], 'number');
      assert.deepEqual(agg.value.rows[0], { hub: 'FRA', cnt: 2, total_qty: 25 });
      assert.deepEqual(agg.value.rows[1], { hub: 'AMS', cnt: 1, total_qty: 7 });
      assert.doesNotThrow(() => JSON.stringify(agg.value));
    }

    const escapeRes = await lake.runQuery({
      sql: "SELECT * FROM read_parquet('../other.parquet')",
    });
    assert.equal(escapeRes.ok, false);
  } finally {
    await fs.rm(rootDir, { recursive: true, force: true });
  }
});

test('create-visra CLI scaffolds a valid fail-closed bundle with CSPRNG secrets and refuses overwrite', async () => {
  const parent = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-create-cli-'));
  const targetDir = path.join(parent, 'my-visra-app');
  const cliPath = path.resolve(process.cwd(), 'packages/create-visra/bin/create-visra.mjs');
  try {
    await execFileAsync(process.execPath, [cliPath, targetDir]);

    const expectedFiles = ['.env.local', 'bundle.mjs', 'schema.sql', 'docker-compose.yml', 'README.md'];
    for (const file of expectedFiles) {
      const stat = await fs.stat(path.join(targetDir, file));
      assert.ok(stat.size > 0, `${file} should be non-empty`);
    }
    const lakeStat = await fs.stat(path.join(targetDir, 'lakehouse'));
    assert.equal(lakeStat.isDirectory(), true);

    const envText = await fs.readFile(path.join(targetDir, '.env.local'), 'utf8');
    assert.equal(envText.includes('CHANGE_ME'), false);
    const keyMatch = envText.match(/^VISRA_TOKEN_SIGNING_KEY=(.+)$/m);
    assert.ok(keyMatch?.[1], 'VISRA_TOKEN_SIGNING_KEY should be generated');
    assert.equal(assertStrongSigningKey(keyMatch[1].trim()).ok, true);

    if (process.platform !== 'win32') {
      const envStat = await fs.stat(path.join(targetDir, '.env.local'));
      assert.equal(envStat.mode & 0o777, 0o600);
    }

    // Load the generated bundle directly through Visra's strict fail-closed loader.
    const loaded = await loadDomainBundleFromPath(path.join(targetDir, 'bundle.mjs'));
    assert.equal(loaded.ok, true, loaded.ok ? '' : `${loaded.error.code}: ${loaded.error.message}`);

    // Second run must refuse to overwrite.
    let failed = false;
    try {
      await execFileAsync(process.execPath, [cliPath, targetDir]);
    } catch {
      failed = true;
    }
    assert.equal(failed, true, 'create-visra must refuse to overwrite existing files');
  } finally {
    await fs.rm(parent, { recursive: true, force: true });
  }
});

test('Live HTTP + PG17: lakehouse 503 unconfigured, 403 non-operator, and CSV -> Postgres -> Parquet -> DuckDB round-trip', async (t) => {
  if (!WRITE_URL || !RO_URL) {
    t.skip('VISRA_LIVE_PG_URL / VISRA_LIVE_PG_RO_URL not set');
    return;
  }

  const writePool = new pg.Pool({ connectionString: WRITE_URL });
  const roPool = new pg.Pool({ connectionString: RO_URL });
  const lakeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'visra-lh-http-'));

  let disabledServer: http.Server | undefined;
  let enabledServer: http.Server | undefined;

  try {
    const ledger = new PgLedgerStore({
      writePool: asTxPool(writePool),
      readOnlyPool: roPool,
      objectTypes: new Map([[ORDER_DEF.typeName, ORDER_DEF]]),
      actionTypes: new Map([[NOOP_ACTION.actionName, NOOP_ACTION]]),
      adapters: new Map(),
      policies: sharedPolicies,
      sourceReader: { getRow: async () => undefined },
    });
    const staging = new PgStagingStore({ writePool: asTxPool(writePool), readOnlyPool: roPool, policies: sharedPolicies });
    const pipelines = new PgPipelineEngine({ writePool: asTxPool(writePool), readOnlyPool: roPool, policies: sharedPolicies });
    const lakehouse = new DuckDbLakehouse({ rootDir: lakeDir });
    const hasDuckDb = await lakehouse.isAvailable();

    const opSigned = signDelegatedToken(OPERATOR_TOKEN, SIGNING_KEY);
    const viewerSigned = signDelegatedToken(VIEWER_TOKEN, SIGNING_KEY);
    assert.equal(opSigned.ok && viewerSigned.ok, true);
    if (!opSigned.ok || !viewerSigned.ok) return;

    // 1. Unconfigured server returns 503 and features.lakehouse === false
    disabledServer = http.createServer(
      createVisraHttpHandler({
        ledger,
        staging,
        pipelines,
        objectTypes: new Map([[ORDER_DEF.typeName, ORDER_DEF]]),
        actionTypes: new Map([[NOOP_ACTION.actionName, NOOP_ACTION]]),
        policies: sharedPolicies,
        signingKey: SIGNING_KEY,
        revocation: ledger.getRevocationStore(),
      }),
    );
    await new Promise<void>((resolve) => disabledServer!.listen(0, '127.0.0.1', resolve));
    const disabledPort = (disabledServer.address() as { port: number }).port;

    const r503 = await fetch(`http://127.0.0.1:${disabledPort}/api/v1/lakehouse/files`, {
      headers: { authorization: `Bearer ${opSigned.value}` },
    });
    assert.equal(r503.status, 503);

    const disabledSchema = (await (
      await fetch(`http://127.0.0.1:${disabledPort}/api/v1/schema`, {
        headers: { authorization: `Bearer ${opSigned.value}` },
      })
    ).json()) as { value: { features: { lakehouse: boolean } } };
    assert.equal(disabledSchema.value.features.lakehouse, false);

    // 2. Enabled server
    enabledServer = http.createServer(
      createVisraHttpHandler({
        ledger,
        staging,
        pipelines,
        lakehouse,
        objectTypes: new Map([[ORDER_DEF.typeName, ORDER_DEF]]),
        actionTypes: new Map([[NOOP_ACTION.actionName, NOOP_ACTION]]),
        policies: sharedPolicies,
        signingKey: SIGNING_KEY,
        revocation: ledger.getRevocationStore(),
      }),
    );
    await new Promise<void>((resolve) => enabledServer!.listen(0, '127.0.0.1', resolve));
    const port = (enabledServer.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    // Non-operator must get 403 even before DuckDB runs.
    const r403 = await fetch(`${base}/api/v1/lakehouse/files`, {
      headers: { authorization: `Bearer ${viewerSigned.value}` },
    });
    assert.equal(r403.status, 403);

    const schemaJson = (await (
      await fetch(`${base}/api/v1/schema`, {
        headers: { authorization: `Bearer ${opSigned.value}` },
      })
    ).json()) as { value: { features: { lakehouse: boolean } } };
    assert.equal(schemaJson.value.features.lakehouse, true);

    if (!hasDuckDb) {
      t.skip('@duckdb/node-api optional native binary not installed');
      return;
    }

    // Ingest CSV into Postgres -> export to Parquet -> query via DuckDB.
    const dsName = `lh_test_${Date.now()}`;
    const csvRes = await fetch(`${base}/api/v1/connectors/csv`, {
      method: 'POST',
      headers: { authorization: `Bearer ${opSigned.value}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        datasetName: dsName,
        csvText: 'id,hub,status\n1,FRA,pending\n2,FRA,shipped\n3,AMS,pending\n',
        visibilityMarkings: { region: 'EU', classification: 'RESTRICTED' },
      }),
    });
    assert.equal(csvRes.status, 201);

    const expRes = await fetch(`${base}/api/v1/lakehouse/export-dataset`, {
      method: 'POST',
      headers: { authorization: `Bearer ${opSigned.value}`, 'content-type': 'application/json' },
      body: JSON.stringify({ datasetName: dsName, fileName: 'orders_lh.parquet' }),
    });
    assert.equal(expRes.status, 201);
    const expJson = (await expRes.json()) as { ok: boolean; value: { fileName: string; rowCount: number } };
    assert.equal(expJson.ok, true);
    assert.equal(expJson.value.rowCount, 3);

    const listRes = await fetch(`${base}/api/v1/lakehouse/files`, {
      headers: { authorization: `Bearer ${opSigned.value}` },
    });
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as { ok: boolean; value: { files: { fileName: string }[] } };
    assert.equal(listJson.value.files.some((f) => f.fileName === 'orders_lh.parquet'), true);

    const qRes = await fetch(`${base}/api/v1/lakehouse/query`, {
      method: 'POST',
      headers: { authorization: `Bearer ${opSigned.value}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        sql: "SELECT hub, COUNT(*) AS cnt FROM read_parquet('orders_lh.parquet') GROUP BY hub ORDER BY cnt DESC",
      }),
    });
    assert.equal(qRes.status, 200);
    const qJson = (await qRes.json()) as { ok: boolean; value: { rows: { hub: string; cnt: number }[] } };
    assert.deepEqual(qJson.value.rows, [
      { hub: 'FRA', cnt: 2 },
      { hub: 'AMS', cnt: 1 },
    ]);

    const badQ = await fetch(`${base}/api/v1/lakehouse/query`, {
      method: 'POST',
      headers: { authorization: `Bearer ${opSigned.value}`, 'content-type': 'application/json' },
      body: JSON.stringify({ sql: "SELECT * FROM read_parquet('../escape.parquet')" }),
    });
    assert.equal(badQ.status, 400);

    // Clean up test dataset table & metadata rows.
    const safeTable = `ds_${dsName}`;
    await writePool.query(`DROP TABLE IF EXISTS "${safeTable}"`);
    await writePool.query(`DELETE FROM visra_lineage_edges WHERE downstream_id IN (SELECT dataset_id FROM visra_datasets WHERE name = $1)`, [dsName]);
    await writePool.query(`DELETE FROM visra_datasets WHERE name = $1`, [dsName]);
  } finally {
    disabledServer?.close();
    enabledServer?.close();
    await writePool.end();
    await roPool.end();
    await fs.rm(lakeDir, { recursive: true, force: true });
  }
});
