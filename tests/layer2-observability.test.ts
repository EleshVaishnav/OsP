import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import {
  createStructuredLogger,
  createTraceContext,
  formatTraceparent,
  parseTraceparent,
} from '../src/observability/index.js';
import { createVisraHttpHandler } from '../src/main.js';
import { PgLedgerStore, PgRevocationLookup } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';

test('W3C traceparent parser rejects malformed or all-zero IDs and propagates valid traceId', () => {
  assert.equal(parseTraceparent(undefined), undefined);
  assert.equal(parseTraceparent('invalid'), undefined);
  assert.equal(parseTraceparent('00-00000000000000000000000000000000-00f067aa0ba902b7-01'), undefined);
  assert.equal(parseTraceparent('00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01'), undefined);

  const incoming = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
  const child = createTraceContext(incoming);
  assert.equal(child.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
  assert.equal(child.parentSpanId, '00f067aa0ba902b7');
  assert.notEqual(child.spanId, '00f067aa0ba902b7');
  assert.match(formatTraceparent(child), /^00-4bf92f3577b34da6a3ce929d0e0e4736-[0-9a-f]{16}-01$/);

  const fresh = createTraceContext(undefined);
  assert.match(fresh.traceId, /^[0-9a-f]{32}$/);
  assert.equal(fresh.parentSpanId, undefined);
});

test('createStructuredLogger emits single-line JSON, filters levels, and redacts sensitive fields', () => {
  const lines: string[] = [];
  const logger = createStructuredLogger({
    service: 'visra',
    nodeId: 'api-test',
    minLevel: 'warn',
    sink: (l) => lines.push(l),
  });

  logger.info('ignored_info', { ok: true });
  assert.equal(lines.length, 0);

  const trace = createTraceContext('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
  logger.warn(
    'auth_failed',
    { authorization: 'Bearer super-secret', nested: { apiKey: 'raw-key', safeField: 'kept' } },
    trace,
  );
  assert.equal(lines.length, 1);
  const parsed = JSON.parse(lines[0]!) as Record<string, unknown>;
  assert.equal(parsed['level'], 'warn');
  assert.equal(parsed['event'], 'auth_failed');
  assert.equal(parsed['traceId'], '4bf92f3577b34da6a3ce929d0e0e4736');
  assert.equal(parsed['authorization'], '[REDACTED]');
  assert.deepEqual(parsed['nested'], { apiKey: '[REDACTED]', safeField: 'kept' });
});

test('HTTP handler propagates W3C traceparent response header and emits structured access log', async () => {
  const logs: Record<string, unknown>[] = [];
  const logger = createStructuredLogger({
    service: 'visra',
    nodeId: 'http-trace-test',
    minLevel: 'info',
    sink: (l) => logs.push(JSON.parse(l) as Record<string, unknown>),
  });
  const stubPool = { query: async () => ({ rows: [], rowCount: 0 }), connect: async () => ({ query: async () => ({ rows: [], rowCount: 0 }), release: () => undefined }) };
  const dummyLedger = new PgLedgerStore({
    writePool: stubPool,
    readOnlyPool: stubPool,
    objectTypes: new Map(),
    actionTypes: new Map(),
    adapters: new Map(),
    policies: { getPolicy: () => undefined },
    sourceReader: { getRow: async () => undefined },
  });
  const dummyStaging = new PgStagingStore({
    writePool: stubPool,
    readOnlyPool: stubPool,
    policies: { getPolicy: () => undefined },
  });

  const server = http.createServer(
    createVisraHttpHandler({
      ledger: dummyLedger,
      staging: dummyStaging,
      objectTypes: new Map(),
      actionTypes: new Map(),
      policies: { getPolicy: () => undefined },
      signingKey: 'trace-test-signing-key-minimum-32-chars-ok!!',
      revocation: new PgRevocationLookup(stubPool),
      logger,
      pingHealth: async () => true,
    }),
  );
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  try {
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const res = await fetch(`${base}/healthz`, {
      headers: { traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-trace-id'), '4bf92f3577b34da6a3ce929d0e0e4736');
    assert.match(res.headers.get('traceparent') ?? '', /^00-4bf92f3577b34da6a3ce929d0e0e4736-[0-9a-f]{16}-01$/);
    const body = (await res.json()) as { version: string };
    assert.equal(body.version, '1.0.0');
    assert.equal(logs.length, 1);
    assert.equal(logs[0]?.['traceId'], '4bf92f3577b34da6a3ce929d0e0e4736');
    assert.equal(logs[0]?.['path'], '/healthz');
    assert.equal(logs[0]?.['status'], 200);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test('Helm chart values enforce non-root hardened SecurityContext and zero default secrets', async () => {
  const values = await fs.readFile(path.resolve(process.cwd(), 'infra/helm/visra/values.yaml'), 'utf8');
  const chart = await fs.readFile(path.resolve(process.cwd(), 'infra/helm/visra/Chart.yaml'), 'utf8');
  assert.match(chart, /version:\s*1\.0\.0/);
  assert.match(values, /runAsNonRoot:\s*true/);
  assert.match(values, /readOnlyRootFilesystem:\s*true/);
  assert.match(values, /allowPrivilegeEscalation:\s*false/);
  assert.match(values, /-\s*ALL/);
  assert.match(values, /automountServiceAccountToken:\s*false/);
  assert.match(values, /existingSecret:/);
  assert.equal(/PASSWORD:|SIGNING_KEY:|API_KEY:/i.test(values), false, 'values.yaml must not contain literal secrets');
});
