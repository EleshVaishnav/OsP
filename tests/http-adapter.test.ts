import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import type { AddressInfo } from 'node:net';
import { createHttpAdapter } from '../src/adapters/http.js';

test('createHttpAdapter rejects un-allowlisted origins and identical RO/RW headers', () => {
  const badOrigin = createHttpAdapter({
    adapterName: 'ssrf_test',
    tier: 'idempotent',
    baseUrl: 'https://evil.example',
    allowedOrigins: ['https://erp.internal'],
    buildMutationPath: () => '/orders/1',
    writeAuthHeader: 'Bearer rw_secret',
  });
  assert.equal(badOrigin.ok, false);
  if (!badOrigin.ok) assert.equal(badOrigin.error.code, 'FORBIDDEN');

  const sameCred = createHttpAdapter({
    adapterName: 'same_cred',
    tier: 'reconcilable_read_after_write',
    baseUrl: 'https://erp.internal',
    allowedOrigins: ['https://erp.internal'],
    buildMutationPath: () => '/orders/1',
    buildProbePath: () => '/orders/1',
    correlationTokenField: 'last_mut_id',
    writeAuthHeader: 'Bearer identical',
    readOnlyAuthHeader: 'Bearer identical',
  });
  assert.equal(sameCred.ok, false);
  if (!sameCred.ok) assert.equal(sameCred.error.code, 'UNAUTHORIZED');
});

test('createHttpAdapter executes real HTTP mutations, headers, 412 conflict, 500 timeout, and RO correlation probe', async () => {
  const seenHeaders: Array<http.IncomingHttpHeaders> = [];
  const seenBodies: Array<Record<string, unknown>> = [];
  const remoteState = new Map<string, Record<string, unknown>>();
  let mode: 'ok' | 'conflict' | 'refuse' | 'server_err' | 'slow' = 'ok';

  const server = http.createServer(async (req, res) => {
    seenHeaders.push(req.headers);
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const id = url.pathname.split('/').pop() ?? '';

    if (req.method === 'GET') {
      if (req.headers['authorization'] !== 'Bearer ro_key') {
        res.writeHead(403);
        res.end('must use RO key');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json', etag: '"v2"' });
      res.end(JSON.stringify(remoteState.get(id) ?? {}));
      return;
    }

    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.from(c));
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
    seenBodies.push(body);

    if (mode === 'slow') {
      await new Promise((r) => setTimeout(r, 250));
    }
    if (mode === 'conflict') {
      res.writeHead(412);
      res.end('etag mismatch');
      return;
    }
    if (mode === 'refuse') {
      res.writeHead(422);
      res.end('cannot cancel shipped order');
      return;
    }
    if (mode === 'server_err') {
      res.writeHead(503);
      res.end('downstream error');
      return;
    }
    remoteState.set(id, { id, ...body });
    res.writeHead(200, { 'content-type': 'application/json', etag: '"v2"' });
    res.end(JSON.stringify({ ok: true }));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Idempotent adapter checks headers, CAS ETag, conflict, refusal, 503 timeout, and abort timeout.
    const idemRes = createHttpAdapter({
      adapterName: 'local_idem',
      tier: 'idempotent',
      baseUrl,
      allowedOrigins: [baseUrl],
      supportsNativeCas: true,
      buildMutationPath: (req) => `/orders/${req.effect.entityId}`,
      writeAuthHeader: 'Bearer rw_key',
      timeoutMs: 80,
    });
    assert.equal(idemRes.ok, true);
    if (!idemRes.ok || !idemRes.value.applyExternalMutation) return;

    const reqPayload = {
      actionId: 'act_1',
      idempotencyKey: 'idem_http_1',
      correlationId: 'cor_http_1',
      expectedRemoteVersion: '"v1"',
      effect: { kind: 'modify_source' as const, entityType: 'Order', entityId: 'O-1', changes: { status: 'cancelled' } },
    };

    const acked = await idemRes.value.applyExternalMutation(reqPayload);
    assert.equal(acked.status, 'acked');
    if (acked.status === 'acked') assert.equal(acked.remoteVersion, '"v2"');
    assert.equal(seenHeaders[0]?.['idempotency-key'], 'idem_http_1');
    assert.equal(seenHeaders[0]?.['if-match'], '"v1"');

    mode = 'conflict';
    const conflict = await idemRes.value.applyExternalMutation(reqPayload);
    assert.equal(conflict.status, 'drift_conflict');

    mode = 'refuse';
    const refused = await idemRes.value.applyExternalMutation(reqPayload);
    assert.equal(refused.status, 'refused');
    if (refused.status === 'refused') assert.equal(refused.code, 'HTTP_422');

    mode = 'server_err';
    const err503 = await idemRes.value.applyExternalMutation(reqPayload);
    assert.equal(err503.status, 'timeout');

    mode = 'slow';
    const timedOut = await idemRes.value.applyExternalMutation(reqPayload);
    assert.equal(timedOut.status, 'timeout');

    // 2. Reconcilable adapter embeds correlationTokenField and probes with separate RO header.
    mode = 'ok';
    const recRes = createHttpAdapter({
      adapterName: 'local_rec',
      tier: 'reconcilable_read_after_write',
      baseUrl,
      allowedOrigins: [baseUrl],
      correlationTokenField: 'last_mut_id',
      buildMutationPath: (req) => `/orders/${req.effect.entityId}`,
      buildProbePath: ({ entityId }) => `/orders/${entityId}`,
      writeAuthHeader: 'Bearer rw_key',
      readOnlyAuthHeader: 'Bearer ro_key',
      timeoutMs: 200,
    });
    assert.equal(recRes.ok, true);
    if (!recRes.ok || !recRes.value.applyExternalMutation || !recRes.value.readOnlyProbe) return;

    await recRes.value.applyExternalMutation({
      ...reqPayload,
      correlationId: 'cor_expected_9',
      effect: { kind: 'modify_source', entityType: 'Order', entityId: 'O-9', changes: { status: 'cancelled' } },
    });
    assert.equal(seenBodies[seenBodies.length - 1]?.['last_mut_id'], 'cor_expected_9');

    const present = await recRes.value.readOnlyProbe({ entityType: 'Order', entityId: 'O-9', correlationId: 'cor_expected_9' });
    assert.equal(present.status, 'correlation_present');

    const overwritten = await recRes.value.readOnlyProbe({ entityType: 'Order', entityId: 'O-9', correlationId: 'cor_other' });
    assert.equal(overwritten.status, 'correlation_mismatch_overwritten');

    const absent = await recRes.value.readOnlyProbe({ entityType: 'Order', entityId: 'O-missing', correlationId: 'cor_expected_9' });
    assert.equal(absent.status, 'correlation_absent_final');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
