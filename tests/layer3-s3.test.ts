import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken } from '../src/policy/token.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgPipelineEngine } from '../src/pipelines/index.js';
import {
  parseNdjsonRecords,
  resolveS3ConfigFromEnv,
  signS3GetRequest,
} from '../src/storage/s3.js';
import { createVisraHttpHandler } from '../src/main.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'layer3-s3-signing-key-minimum-32-chars-ok!!!!';

const EU_TOKEN: DelegatedToken = {
  tokenId: 'tok_s3_eu',
  actorId: 'human:eu-ops',
  callerChain: ['human:eu-ops'],
  roles: ['ops', 'visra_operator'],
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
  backingTable: 'visra_s3_dummy',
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

test('SigV4 signer produces deterministic AWS4-HMAC-SHA256 header and rejects invalid bucket/key', () => {
  const fixedDate = new Date('2026-12-26T10:00:00.000Z');
  const s1 = signS3GetRequest({
    endpoint: 'https://s3.us-east-1.amazonaws.com',
    region: 'us-east-1',
    bucket: 'visra-data',
    key: 'exports/orders.ndjson',
    accessKeyId: 'AKIAEXAMPLE',
    secretAccessKey: 'SECRETEXAMPLE',
    now: fixedDate,
  });
  const s2 = signS3GetRequest({
    endpoint: 'https://s3.us-east-1.amazonaws.com',
    region: 'us-east-1',
    bucket: 'visra-data',
    key: 'exports/orders.ndjson',
    accessKeyId: 'AKIAEXAMPLE',
    secretAccessKey: 'SECRETEXAMPLE',
    now: fixedDate,
  });
  assert.equal(s1.ok && s2.ok, true);
  if (s1.ok && s2.ok) {
    assert.equal(s1.value.url, 'https://s3.us-east-1.amazonaws.com/visra-data/exports/orders.ndjson');
    assert.equal(s1.value.headers['authorization'], s2.value.headers['authorization']);
    assert.match(
      s1.value.headers['authorization'] ?? '',
      /^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE\/20261226\/us-east-1\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/,
    );
  }
  assert.equal(
    signS3GetRequest({
      endpoint: 'https://s3.amazonaws.com',
      region: 'us-east-1',
      bucket: 'BAD_BUCKET!',
      key: 'a.csv',
      accessKeyId: 'k',
      secretAccessKey: 's',
    }).ok,
    false,
  );
  assert.equal(
    signS3GetRequest({
      endpoint: 'https://s3.amazonaws.com',
      region: 'us-east-1',
      bucket: 'visra-data',
      key: '../escape.csv',
      accessKeyId: 'k',
      secretAccessKey: 's',
    }).ok,
    false,
  );
  assert.equal(resolveS3ConfigFromEnv({ VISRA_S3_ENDPOINT: 'http://127.0.0.1:9000', VISRA_S3_ACCESS_KEY_ID: 'a', VISRA_S3_SECRET_ACCESS_KEY: 'b' }).ok, false);
});

test('parseNdjsonRecords parses valid NDJSON lines and rejects bad JSON or non-objects', () => {
  const okRes = parseNdjsonRecords('{"id":"1","qty":5}\n{"id":"2","qty":8}\n');
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.deepEqual(okRes.value.headers, ['id', 'qty']);
    assert.equal(okRes.value.rows.length, 2);
  }
  assert.equal(parseNdjsonRecords('not-json').ok, false);
  assert.equal(parseNdjsonRecords('[1,2,3]').ok, false);
  assert.equal(parseNdjsonRecords('  \n').ok, false);
});

test(
  'Live PostgreSQL 17 Layer 3 S3 connector: SigV4 headers sent, redirects blocked, NDJSON materialized into ds_* with lineage',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);
    let s3Server: http.Server | undefined;
    let visraServer: http.Server | undefined;
    let seenAuth = '';

    try {
      await writePool.query('DROP TABLE IF EXISTS "ds_l3_s3_orders"');
      await writePool.query(
        'TRUNCATE "visra_lineage_edges", "visra_pipeline_runs", "visra_pipelines", "visra_datasets", "visra_data_sources", "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_revoked_tokens"',
      );

      s3Server = http.createServer((req, res) => {
        seenAuth = String(req.headers['authorization'] ?? '');
        if (req.url?.endsWith('/redirect.ndjson')) {
          res.writeHead(302, { location: 'http://127.0.0.1:9/internal' });
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/x-ndjson' });
        res.end('{"order_id":"S3-1","region":"EU","amount":120}\n{"order_id":"S3-2","region":"EU","amount":80}\n');
      });
      await new Promise<void>((r) => s3Server!.listen(0, '127.0.0.1', () => r()));
      const s3Origin = `http://127.0.0.1:${(s3Server.address() as { port: number }).port}`;

      const ledger = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['nop', NOOP_ACTION]]),
        adapters: new Map(),
        policies: sharedPolicies,
        sourceReader: { getRow: async () => undefined },
      });
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const pipelines = new PgPipelineEngine({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });

      visraServer = http.createServer(
        createVisraHttpHandler({
          ledger,
          staging,
          pipelines,
          s3Config: {
            endpoint: s3Origin,
            region: 'us-east-1',
            accessKeyId: 'TESTKEY',
            secretAccessKey: 'TESTSECRET',
            allowedOrigins: [s3Origin],
          },
          objectTypes: new Map([['Order', ORDER_DEF]]),
          actionTypes: new Map([['nop', NOOP_ACTION]]),
          policies: sharedPolicies,
          signingKey: SIGNING_KEY,
          revocation: ledger.getRevocationStore(),
        }),
      );
      await new Promise<void>((r) => visraServer!.listen(0, '127.0.0.1', () => r()));
      const base = `http://127.0.0.1:${(visraServer.address() as { port: number }).port}`;
      const euTok = signDelegatedToken(EU_TOKEN, SIGNING_KEY);
      assert.ok(euTok.ok);
      const hdr = { authorization: `Bearer ${euTok.value}`, 'content-type': 'application/json' };
      const euMark = { region: 'EU', classification: 'RESTRICTED' };

      // Redirect SSRF bypass rejected.
      const redirRes = await fetch(`${base}/api/v1/connectors/s3`, {
        method: 'POST',
        headers: hdr,
        body: JSON.stringify({
          datasetName: 'l3_s3_orders',
          bucket: 'visra-test',
          key: 'redirect.ndjson',
          format: 'ndjson',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(redirRes.status, 400);

      // Valid NDJSON ingest succeeds, sends real SigV4 header, creates ds_* table, records lineage.
      const okRes = await fetch(`${base}/api/v1/connectors/s3`, {
        method: 'POST',
        headers: hdr,
        body: JSON.stringify({
          datasetName: 'l3_s3_orders',
          bucket: 'visra-test',
          key: 'orders.ndjson',
          format: 'ndjson',
          visibilityMarkings: euMark,
        }),
      });
      assert.equal(okRes.status, 201);
      assert.match(seenAuth, /^AWS4-HMAC-SHA256 Credential=TESTKEY\//);
      const roCount = await roPool.query<{ c: string | number }>('SELECT COUNT(*) AS c FROM "ds_l3_s3_orders"');
      assert.equal(Number(roCount.rows[0]?.c), 2);
      const lin = (await (await fetch(`${base}/api/v1/lineage`, { headers: hdr })).json()) as { value: { edges: unknown[] } };
      assert.equal(lin.value.edges.length, 1);
    } finally {
      if (visraServer) await new Promise<void>((r) => visraServer!.close(() => r()));
      if (s3Server) await new Promise<void>((r) => s3Server!.close(() => r()));
      await writePool.end();
      await roPool.end();
    }
  },
);
