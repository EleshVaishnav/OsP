/**
 * Visra v1.0.0 (Layer 4 — Enterprise Auth) (src/policy/oidc.ts).
 * Zero-dependency OIDC / JWT verifier using Node's built-in `node:crypto` (RS256 + JWKS).
 *
 * Security invariants:
 *   - Enforces `alg === "RS256"` (blocks `none` and `HS256` algorithm-confusion attacks).
 *   - Enforces exact `iss` and `aud` match, plus `exp` and `nbf` (max 60s clock skew).
 *   - SSRF-guarded JWKS fetch (`https://` required unless origin appears in `allowedOrigins`, redirects blocked).
 *   - Maps only explicitly allowlisted claims into `DelegatedToken.attributes`.
 */

import { createPublicKey, verify, type JsonWebKey, type KeyObject } from 'node:crypto';
import { err, ok, type Result } from '../contract/index.js';
import { validatePrincipalToken, type DelegatedToken } from './index.js';

export interface OidcConfig {
  readonly issuer: string;
  readonly audience: string;
  readonly jwksUri: string;
  readonly allowedOrigins: readonly string[];
  readonly attributeClaims: readonly string[];
  readonly clockSkewSeconds?: number;
  readonly jwksCacheTtlSeconds?: number;
}

interface JwkWithKid extends JsonWebKey {
  readonly kid?: string;
  readonly kty?: string;
  readonly alg?: string;
  readonly use?: string;
}

export function resolveOidcConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): Result<OidcConfig | undefined> {
  const issuer = (env['VISRA_OIDC_ISSUER'] ?? '').trim();
  if (!issuer) return ok(undefined);
  const audience = (env['VISRA_OIDC_AUDIENCE'] ?? '').trim();
  const jwksUri = (env['VISRA_OIDC_JWKS_URI'] ?? '').trim();
  if (!audience || !jwksUri) {
    return err('UNAUTHORIZED', 'VISRA_OIDC_AUDIENCE and VISRA_OIDC_JWKS_URI are required when VISRA_OIDC_ISSUER is set');
  }
  const allowedOrigins = (env['VISRA_OIDC_ALLOWED_ORIGINS'] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  let parsed: URL;
  try {
    parsed = new URL(jwksUri);
  } catch {
    return err('INVALID_PARAMS', `Invalid VISRA_OIDC_JWKS_URI "${jwksUri}"`);
  }
  if (parsed.protocol !== 'https:' && !allowedOrigins.includes(parsed.origin)) {
    return err('FORBIDDEN', `OIDC JWKS origin "${parsed.origin}" must use https:// or appear in VISRA_OIDC_ALLOWED_ORIGINS`);
  }
  const attributeClaims = (env['VISRA_OIDC_ATTR_CLAIMS'] ?? 'region,classification')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return ok({
    issuer,
    audience,
    jwksUri: parsed.toString(),
    allowedOrigins,
    attributeClaims,
    clockSkewSeconds: 60,
    jwksCacheTtlSeconds: 300,
  });
}

function decodeJsonSegment(b64u: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(b64u, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

export class OidcJwtVerifier {
  private readonly config: OidcConfig;
  private cachedKeys = new Map<string, KeyObject>();
  private cacheExpiresAtMs = 0;

  constructor(config: OidcConfig) {
    this.config = config;
  }

  private async fetchJwks(): Promise<Result<Map<string, KeyObject>>> {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(this.config.jwksUri);
    } catch {
      return err('INVALID_PARAMS', `Invalid JWKS URL "${this.config.jwksUri}"`);
    }
    if (parsedUrl.protocol !== 'https:' && !this.config.allowedOrigins.includes(parsedUrl.origin)) {
      return err('FORBIDDEN', `JWKS origin "${parsedUrl.origin}" is not allowed`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    let payload: unknown;
    try {
      const res = await fetch(parsedUrl.toString(), { redirect: 'error', signal: controller.signal });
      if (!res.ok) return err('UNAUTHORIZED', `JWKS fetch failed with HTTP ${res.status}`);
      payload = await res.json();
    } catch (e) {
      return err('UNAUTHORIZED', e instanceof Error ? e.message : 'JWKS fetch failed');
    } finally {
      clearTimeout(timer);
    }
    const keys = (payload as { keys?: unknown })?.keys;
    if (!Array.isArray(keys)) {
      return err('UNAUTHORIZED', 'JWKS payload missing keys array');
    }
    const map = new Map<string, KeyObject>();
    for (const raw of keys) {
      const jwk = raw as JwkWithKid;
      if (jwk.kty !== 'RSA' || !jwk.kid) continue;
      if (jwk.alg && jwk.alg !== 'RS256') continue;
      try {
        const keyObj = createPublicKey({ key: jwk, format: 'jwk' });
        map.set(jwk.kid, keyObj);
      } catch {
        // Ignore malformed JWK entries safely.
      }
    }
    if (map.size === 0) {
      return err('UNAUTHORIZED', 'JWKS contains no usable RS256 signing keys');
    }
    this.cachedKeys = map;
    this.cacheExpiresAtMs = Date.now() + (this.config.jwksCacheTtlSeconds ?? 300) * 1000;
    return ok(map);
  }

  private async getKey(kid: string): Promise<Result<KeyObject>> {
    if (Date.now() < this.cacheExpiresAtMs) {
      const hit = this.cachedKeys.get(kid);
      if (hit) return ok(hit);
    }
    const refreshed = await this.fetchJwks();
    if (!refreshed.ok) return refreshed;
    const found = refreshed.value.get(kid);
    if (!found) {
      return err('UNAUTHORIZED', `Unknown JWKS key id "${kid}"`);
    }
    return ok(found);
  }

  public async verifyJwt(
    rawToken: string | undefined,
    nowIso: string,
  ): Promise<Result<DelegatedToken>> {
    if (!rawToken || !rawToken.trim()) {
      return err('UNAUTHORIZED', 'Missing bearer JWT');
    }
    const parts = rawToken.trim().split('.');
    if (parts.length !== 3) {
      return err('UNAUTHORIZED', 'Malformed JWT format');
    }
    const [headerB64, payloadB64, sigB64] = parts;
    if (!headerB64 || !payloadB64 || !sigB64) {
      return err('UNAUTHORIZED', 'Malformed JWT segments');
    }

    const header = decodeJsonSegment(headerB64);
    const claims = decodeJsonSegment(payloadB64);
    if (!header || !claims) {
      return err('UNAUTHORIZED', 'Invalid JWT JSON segments');
    }
    if (header['alg'] !== 'RS256') {
      return err('UNAUTHORIZED', `Unsupported JWT algorithm "${String(header['alg'])}" (only RS256 allowed)`);
    }
    const kid = typeof header['kid'] === 'string' ? header['kid'] : '';
    if (!kid) {
      return err('UNAUTHORIZED', 'JWT header missing kid');
    }

    const keyRes = await this.getKey(kid);
    if (!keyRes.ok) return keyRes;

    const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
    const signature = Buffer.from(sigB64, 'base64url');
    const verified = verify('sha256', signingInput, keyRes.value, signature);
    if (!verified) {
      return err('UNAUTHORIZED', 'Invalid RS256 JWT signature');
    }

    if (claims['iss'] !== this.config.issuer) {
      return err('UNAUTHORIZED', 'JWT issuer mismatch');
    }
    const aud = claims['aud'];
    const audMatches =
      aud === this.config.audience ||
      (Array.isArray(aud) && aud.includes(this.config.audience));
    if (!audMatches) {
      return err('UNAUTHORIZED', 'JWT audience mismatch');
    }

    const nowSec = Math.floor(Date.parse(nowIso) / 1000);
    const skew = Math.min(60, Math.max(0, this.config.clockSkewSeconds ?? 60));
    if (typeof claims['exp'] !== 'number' || claims['exp'] + skew <= nowSec) {
      return err('TOKEN_EXPIRED', 'OIDC JWT has expired');
    }
    if (typeof claims['nbf'] === 'number' && claims['nbf'] - skew > nowSec) {
      return err('UNAUTHORIZED', 'OIDC JWT is not yet valid (nbf)');
    }

    const sub = typeof claims['sub'] === 'string' ? claims['sub'].trim() : '';
    if (!sub) {
      return err('UNAUTHORIZED', 'JWT missing sub claim');
    }
    const tokenId = typeof claims['jti'] === 'string' && claims['jti'].trim()
      ? claims['jti'].trim()
      : `oidc:${sub}:${claims['exp']}`;

    const rawRoles: string[] = [];
    if (Array.isArray(claims['roles'])) {
      for (const r of claims['roles']) if (typeof r === 'string') rawRoles.push(r);
    }
    const realmAccess = claims['realm_access'] as { roles?: unknown } | undefined;
    if (realmAccess && Array.isArray(realmAccess.roles)) {
      for (const r of realmAccess.roles) if (typeof r === 'string') rawRoles.push(r);
    }
    if (Array.isArray(claims['groups'])) {
      for (const g of claims['groups']) if (typeof g === 'string') rawRoles.push(g);
    }
    const roles = Array.from(new Set(rawRoles));

    const attributes: Record<string, string> = {};
    for (const claimName of this.config.attributeClaims) {
      const val = claims[claimName];
      if (typeof val === 'string') {
        attributes[claimName] = val;
      }
    }

    const token: DelegatedToken = {
      tokenId,
      actorId: `oidc:${sub}`,
      callerChain: [`oidc:${sub}`],
      roles,
      attributes,
      expiresAtIso: new Date(claims['exp'] * 1000).toISOString(),
    };
    return validatePrincipalToken(token);
  }
}
