import assert from 'node:assert/strict';
import { createSign, generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { OidcJwtVerifier, resolveOidcConfigFromEnv } from '../src/policy/oidc.js';
import { PgLedgerStore, PgRevocationLookup } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { createVisraHttpHandler } from '../src/main.js';

function signRs256Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKeyPem: string,
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signer = createSign('RSA-SHA256');
  signer.update(`${h}.${p}`);
  signer.end();
  const sig = signer.sign(privateKeyPem).toString('base64url');
  return `${h}.${p}.${sig}`;
}

test('OidcJwtVerifier verifies RS256 JWKS tokens, rejects alg confusion / bad iss / bad aud / expiry, and works over HTTP', async () => {
  assert.equal(
    resolveOidcConfigFromEnv({
      VISRA_OIDC_ISSUER: 'https://idp.example.com',
      VISRA_OIDC_AUDIENCE: 'visra',
      VISRA_OIDC_JWKS_URI: 'http://127.0.0.1:9999/jwks',
    }).ok,
    false,
  );

  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  const jwksServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [publicJwk] }));
  });
  await new Promise<void>((r) => jwksServer.listen(0, '127.0.0.1', () => r()));
  let apiServer: http.Server | undefined;

  try {
    const jwksOrigin = `http://127.0.0.1:${(jwksServer.address() as { port: number }).port}`;
    const verifier = new OidcJwtVerifier({
      issuer: 'https://idp.example.com',
      audience: 'visra-api',
      jwksUri: `${jwksOrigin}/.well-known/jwks.json`,
      allowedOrigins: [jwksOrigin],
      attributeClaims: ['region', 'classification'],
      clockSkewSeconds: 30,
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const nowIso = new Date(nowSec * 1000).toISOString();

    const validJwt = signRs256Jwt(
      { alg: 'RS256', kid: 'k1', typ: 'JWT' },
      {
        iss: 'https://idp.example.com',
        aud: 'visra-api',
        sub: 'alice@example.com',
        jti: 'jwt_1',
        iat: nowSec - 10,
        exp: nowSec + 3600,
        roles: ['ops'],
        region: 'EU',
        classification: 'RESTRICTED',
        unlisted_claim: 'ignored',
      },
      privatePem,
    );
    const okTok = await verifier.verifyJwt(validJwt, nowIso);
    assert.equal(okTok.ok, true);
    if (okTok.ok) {
      assert.equal(okTok.value.actorId, 'oidc:alice@example.com');
      assert.deepEqual(okTok.value.roles, ['ops']);
      assert.deepEqual(okTok.value.attributes, { region: 'EU', classification: 'RESTRICTED' });
    }

    // Algorithm confusion rejected (HS256 / none).
    const fakeHs = `${Buffer.from(JSON.stringify({ alg: 'HS256', kid: 'k1' })).toString('base64url')}.${Buffer.from(JSON.stringify({ sub: 'x' })).toString('base64url')}.sig`;
    assert.equal((await verifier.verifyJwt(fakeHs, nowIso)).ok, false);

    // Wrong issuer & audience rejected.
    const badIss = signRs256Jwt(
      { alg: 'RS256', kid: 'k1' },
      { iss: 'https://evil.example.com', aud: 'visra-api', sub: 'a', exp: nowSec + 3600 },
      privatePem,
    );
    assert.equal((await verifier.verifyJwt(badIss, nowIso)).ok, false);

    const badAud = signRs256Jwt(
      { alg: 'RS256', kid: 'k1' },
      { iss: 'https://idp.example.com', aud: 'other', sub: 'a', exp: nowSec + 3600 },
      privatePem,
    );
    assert.equal((await verifier.verifyJwt(badAud, nowIso)).ok, false);

    // Expired JWT rejected.
    const expired = signRs256Jwt(
      { alg: 'RS256', kid: 'k1' },
      { iss: 'https://idp.example.com', aud: 'visra-api', sub: 'a', exp: nowSec - 120 },
      privatePem,
    );
    const expRes = await verifier.verifyJwt(expired, nowIso);
    assert.equal(expRes.ok, false);
    if (!expRes.ok) assert.equal(expRes.error.code, 'TOKEN_EXPIRED');

    // Live HTTP /api/v1/schema accepts RS256 OIDC JWT cleanly.
    const stubPool = {
      query: async () => ({ rows: [], rowCount: 0 }),
      connect: async () => ({ query: async () => ({ rows: [], rowCount: 0 }), release: () => undefined }),
    };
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
    apiServer = http.createServer(
      createVisraHttpHandler({
        ledger: dummyLedger,
        staging: dummyStaging,
        oidcVerifier: verifier,
        objectTypes: new Map(),
        actionTypes: new Map(),
        policies: { getPolicy: () => undefined },
        signingKey: 'oidc-http-test-signing-key-32-chars-minimum!!',
        revocation: new PgRevocationLookup(stubPool),
      }),
    );
    await new Promise<void>((r) => apiServer!.listen(0, '127.0.0.1', () => r()));
    const base = `http://127.0.0.1:${(apiServer.address() as { port: number }).port}`;
    const schemaRes = await fetch(`${base}/api/v1/schema`, {
      headers: { authorization: `Bearer ${validJwt}` },
    });
    assert.equal(schemaRes.status, 200);
    const schemaBody = (await schemaRes.json()) as {
      value: { version: string; actor: { actorId: string }; features: { oidc: boolean } };
    };
    assert.equal(schemaBody.value.version, '1.0.0');
    assert.equal(schemaBody.value.actor.actorId, 'oidc:alice@example.com');
    assert.equal(schemaBody.value.features.oidc, true);
  } finally {
    if (apiServer) await new Promise<void>((r) => apiServer!.close(() => r()));
    await new Promise<void>((r) => jwksServer.close(() => r()));
  }
});

test('Multi-cloud Terraform modules enforce TLS/private access/encryption with zero default passwords', async () => {
  const aws = await fs.readFile(path.resolve(process.cwd(), 'infra/terraform/aws/main.tf'), 'utf8');
  const gcp = await fs.readFile(path.resolve(process.cwd(), 'infra/terraform/gcp/main.tf'), 'utf8');
  const azure = await fs.readFile(path.resolve(process.cwd(), 'infra/terraform/azure/main.tf'), 'utf8');

  assert.match(aws, /manage_master_user_password\s*=\s*true/);
  assert.match(aws, /storage_encrypted\s*=\s*true/);
  assert.match(aws, /block_public_acls\s*=\s*true/);
  assert.match(aws, /publicly_accessible\s*=\s*false/);

  assert.match(gcp, /ssl_mode\s*=\s*"ENCRYPTED_ONLY"/);
  assert.match(gcp, /public_access_prevention\s*=\s*"enforced"/);
  assert.match(gcp, /ipv4_enabled\s*=\s*false/);
  assert.match(gcp, /enable_private_nodes\s*=\s*true/);

  assert.match(azure, /min_tls_version\s*=\s*"TLS1_2"/);
  assert.match(azure, /https_traffic_only_enabled\s*=\s*true/);
  assert.match(azure, /public_network_access_enabled\s*=\s*false/);
  assert.match(azure, /allow_nested_items_to_be_public\s*=\s*false/);
});
