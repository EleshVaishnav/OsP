/**
 * Real HMAC-SHA256 signed token creation & verification (src/policy/token.ts).
 * Uses Node's built-in node:crypto with constant-time signature checks (zero external JWT bloat).
 * Fails closed on malformed, tampered, expired, or empty-claim tokens (I4 / I5).
 */

import { createHmac, timingSafeEqual } from 'node:crypto';
import { err, ok, type Result } from '../contract/index.js';
import { validatePrincipalToken, type DelegatedToken } from './index.js';

const TOKEN_VERSION = 'v1';
const MIN_SECRET_LENGTH = 32;

function toBase64Url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function fromBase64Url(input: string): Buffer {
  return Buffer.from(input, 'base64url');
}

function computeSignature(signingKey: string, payloadB64: string): Buffer {
  return createHmac('sha256', signingKey).update(`${TOKEN_VERSION}.${payloadB64}`).digest();
}

export function assertStrongSigningKey(signingKey: string): Result<string> {
  if (!signingKey || signingKey.length < MIN_SECRET_LENGTH || signingKey.includes('CHANGE_ME')) {
    return err(
      'UNAUTHORIZED',
      `VISRA_TOKEN_SIGNING_KEY must be at least ${MIN_SECRET_LENGTH} characters and not a placeholder`,
    );
  }
  return ok(signingKey);
}

/**
 * Signs a DelegatedToken as `v1.<base64url(json)>.<base64url(hmac-sha256)>`.
 */
export function signDelegatedToken(token: DelegatedToken, signingKey: string): Result<string> {
  const keyCheck = assertStrongSigningKey(signingKey);
  if (!keyCheck.ok) return keyCheck;
  const tokenCheck = validatePrincipalToken(token);
  if (!tokenCheck.ok) return tokenCheck;

  const payloadB64 = toBase64Url(JSON.stringify(tokenCheck.value));
  const sigB64 = toBase64Url(computeSignature(signingKey, payloadB64));
  return ok(`${TOKEN_VERSION}.${payloadB64}.${sigB64}`);
}

/**
 * Verifies signature (constant-time), structure, and expiration.
 * Does NOT trust any unverified claim; checks revocation separately in Postgres (I5).
 */
export function verifySignedToken(
  rawToken: string | undefined,
  signingKey: string,
  nowIso: string,
): Result<DelegatedToken> {
  const keyCheck = assertStrongSigningKey(signingKey);
  if (!keyCheck.ok) return keyCheck;
  if (!rawToken || !rawToken.trim()) {
    return err('UNAUTHORIZED', 'Missing bearer token (fail-closed)');
  }
  const parts = rawToken.trim().split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_VERSION) {
    return err('UNAUTHORIZED', 'Malformed token format');
  }
  const payloadB64 = parts[1];
  const sigB64 = parts[2];
  if (!payloadB64 || !sigB64) {
    return err('UNAUTHORIZED', 'Malformed token segments');
  }

  let suppliedSig: Buffer;
  try {
    suppliedSig = fromBase64Url(sigB64);
  } catch {
    return err('UNAUTHORIZED', 'Invalid token signature encoding');
  }
  const expectedSig = computeSignature(signingKey, payloadB64);
  if (
    suppliedSig.length !== expectedSig.length ||
    !timingSafeEqual(suppliedSig, expectedSig)
  ) {
    return err('UNAUTHORIZED', 'Invalid token signature');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(fromBase64Url(payloadB64).toString('utf8'));
  } catch {
    return err('UNAUTHORIZED', 'Invalid token payload JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return err('UNAUTHORIZED', 'Invalid token payload shape');
  }
  const rec = parsed as Record<string, unknown>;
  if (
    typeof rec['tokenId'] !== 'string' ||
    typeof rec['actorId'] !== 'string' ||
    !Array.isArray(rec['callerChain']) ||
    !rec['callerChain'].every((c) => typeof c === 'string') ||
    !Array.isArray(rec['roles']) ||
    !rec['roles'].every((r) => typeof r === 'string') ||
    !rec['attributes'] ||
    typeof rec['attributes'] !== 'object' ||
    Array.isArray(rec['attributes']) ||
    typeof rec['expiresAtIso'] !== 'string'
  ) {
    return err('UNAUTHORIZED', 'Missing or invalid token claims');
  }

  const attrsRaw = rec['attributes'] as Record<string, unknown>;
  const attributes: Record<string, string> = {};
  for (const [k, v] of Object.entries(attrsRaw)) {
    if (typeof v !== 'string') {
      return err('UNAUTHORIZED', `Token attribute "${k}" must be a string`);
    }
    attributes[k] = v;
  }

  const token: DelegatedToken = {
    tokenId: rec['tokenId'],
    actorId: rec['actorId'],
    callerChain: rec['callerChain'] as string[],
    roles: rec['roles'] as string[],
    attributes,
    expiresAtIso: rec['expiresAtIso'],
  };

  const valid = validatePrincipalToken(token);
  if (!valid.ok) return valid;

  const nowMs = Date.parse(nowIso);
  const expMs = Date.parse(token.expiresAtIso);
  if (Number.isNaN(nowMs) || expMs <= nowMs) {
    return err('TOKEN_EXPIRED', `Token "${token.tokenId}" expired at ${token.expiresAtIso}`);
  }
  return ok(token);
}
