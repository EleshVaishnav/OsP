/**
 * Visra v1.0.0 (Layer 3 — S3-Compatible Object Storage Connector) (src/storage/s3.ts).
 * Pure Node `node:crypto` AWS Signature Version 4 (SigV4) client — zero AWS SDK bloat.
 * Compatible with AWS S3, Google Cloud Storage S3 Interop, MinIO, and Cloudflare R2.
 * Enforces explicit origin allowlisting (`allowedOrigins`) and disables redirects (SSRF guard).
 */

import { createHash, createHmac } from 'node:crypto';
import { err, ok, type Result } from '../contract/index.js';

export type ObjectDataFormat = 'csv' | 'json' | 'ndjson';

export interface S3ConnectorConfig {
  readonly endpoint: string;
  readonly region: string;
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly allowedOrigins: readonly string[];
  readonly sessionToken?: string;
}

function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) =>
    `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function encodeS3Path(key: string): string {
  return key
    .replace(/^\/+/, '')
    .split('/')
    .map((seg) => rfc3986Encode(seg))
    .join('/');
}

function toAmzDate(date: Date): { readonly amzDate: string; readonly dateStamp: string } {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

/**
 * Resolves optional S3 connector config from environment variables.
 * Returns `ok(undefined)` when unconfigured (fail-closed 503 on route).
 */
export function resolveS3ConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): Result<S3ConnectorConfig | undefined> {
  const endpoint = (env['VISRA_S3_ENDPOINT'] ?? '').trim();
  if (!endpoint) return ok(undefined);
  const accessKeyId = (env['VISRA_S3_ACCESS_KEY_ID'] ?? '').trim();
  const secretAccessKey = (env['VISRA_S3_SECRET_ACCESS_KEY'] ?? '').trim();
  const region = (env['VISRA_S3_REGION'] ?? 'us-east-1').trim();
  const allowedOrigins = (env['VISRA_S3_ALLOWED_ORIGINS'] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (!accessKeyId || !secretAccessKey) {
    return err('UNAUTHORIZED', 'VISRA_S3_ACCESS_KEY_ID and VISRA_S3_SECRET_ACCESS_KEY are required when VISRA_S3_ENDPOINT is set');
  }
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    return err('INVALID_PARAMS', `Invalid VISRA_S3_ENDPOINT "${endpoint}"`);
  }
  if (parsed.protocol !== 'https:' && !allowedOrigins.includes(parsed.origin)) {
    return err('FORBIDDEN', `S3 endpoint "${parsed.origin}" must use https:// or appear in VISRA_S3_ALLOWED_ORIGINS`);
  }
  if (!allowedOrigins.includes(parsed.origin)) {
    return err('FORBIDDEN', `S3 endpoint origin "${parsed.origin}" must be listed in VISRA_S3_ALLOWED_ORIGINS`);
  }
  const sessionToken = (env['VISRA_S3_SESSION_TOKEN'] ?? '').trim() || undefined;
  return ok({
    endpoint: parsed.origin,
    region,
    accessKeyId,
    secretAccessKey,
    allowedOrigins,
    ...(sessionToken ? { sessionToken } : {}),
  });
}

/**
 * Signs an S3 GET request using AWS Signature Version 4 (path-style URL).
 */
export function signS3GetRequest(args: {
  readonly endpoint: string;
  readonly region: string;
  readonly bucket: string;
  readonly key: string;
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
  readonly now?: Date;
}): Result<{ readonly url: string; readonly headers: Readonly<Record<string, string>> }> {
  let baseUrl: URL;
  try {
    baseUrl = new URL(args.endpoint);
  } catch {
    return err('INVALID_PARAMS', `Invalid S3 endpoint "${args.endpoint}"`);
  }
  const bucket = args.bucket.trim();
  const key = args.key.trim().replace(/^\/+/, '');
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) {
    return err('INVALID_IDENTIFIER', `Invalid S3 bucket name "${bucket}"`);
  }
  if (!key || key.includes('..')) {
    return err('INVALID_IDENTIFIER', `Invalid S3 object key "${args.key}"`);
  }

  const canonicalUri = `/${rfc3986Encode(bucket)}/${encodeS3Path(key)}`;
  const { amzDate, dateStamp } = toAmzDate(args.now ?? new Date());
  const payloadHash = sha256Hex('');
  const host = baseUrl.host;

  const canonicalHeadersList: [string, string][] = [
    ['host', host],
    ['x-amz-content-sha256', payloadHash],
    ['x-amz-date', amzDate],
  ];
  if (args.sessionToken) {
    canonicalHeadersList.push(['x-amz-security-token', args.sessionToken.trim()]);
  }
  canonicalHeadersList.sort((a, b) => a[0].localeCompare(b[0]));

  const canonicalHeaders = canonicalHeadersList.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = canonicalHeadersList.map(([k]) => k).join(';');
  const canonicalRequest = ['GET', canonicalUri, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');

  const credentialScope = `${dateStamp}/${args.region}/s3/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${args.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, args.region);
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  const headers: Record<string, string> = {
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${args.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    ...(args.sessionToken ? { 'x-amz-security-token': args.sessionToken.trim() } : {}),
  };

  return ok({
    url: `${baseUrl.origin}${canonicalUri}`,
    headers,
  });
}

/**
 * Fetches an object from an allowlisted S3-compatible endpoint with SigV4 auth and size cap.
 */
export async function fetchS3ObjectText(args: {
  readonly config: S3ConnectorConfig;
  readonly bucket: string;
  readonly key: string;
  readonly maxBytes?: number;
  readonly timeoutMs?: number;
}): Promise<Result<string>> {
  let endpointUrl: URL;
  try {
    endpointUrl = new URL(args.config.endpoint);
  } catch {
    return err('INVALID_PARAMS', `Invalid S3 endpoint "${args.config.endpoint}"`);
  }
  if (!args.config.allowedOrigins.includes(endpointUrl.origin)) {
    return err('FORBIDDEN', `S3 origin "${endpointUrl.origin}" is outside allowedOrigins`);
  }
  const signed = signS3GetRequest({
    endpoint: endpointUrl.origin,
    region: args.config.region,
    bucket: args.bucket,
    key: args.key,
    accessKeyId: args.config.accessKeyId,
    secretAccessKey: args.config.secretAccessKey,
    ...(args.config.sessionToken ? { sessionToken: args.config.sessionToken } : {}),
  });
  if (!signed.ok) return signed;

  const maxBytes = args.maxBytes ?? 10 * 1024 * 1024;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), args.timeoutMs ?? 10_000);
  try {
    const res = await fetch(signed.value.url, {
      method: 'GET',
      headers: signed.value.headers,
      redirect: 'error',
      signal: controller.signal,
    });
    if (!res.ok) {
      return err(
        res.status === 404 ? 'TARGET_NOT_FOUND' : 'INVALID_PARAMS',
        `S3 GET returned HTTP ${res.status}`,
      );
    }
    const contentLen = Number(res.headers.get('content-length') ?? '0');
    if (contentLen > maxBytes) {
      return err('QUERY_LIMIT_EXCEEDED', `S3 object exceeds ${maxBytes} byte limit`);
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      return err('QUERY_LIMIT_EXCEEDED', `S3 object exceeds ${maxBytes} byte limit`);
    }
    return ok(buf.toString('utf8'));
  } catch (e) {
    return err('INVALID_PARAMS', e instanceof Error ? e.message : 'S3 fetch failed');
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Parses NDJSON (line-delimited JSON objects) into tabular header + row arrays.
 */
export function parseNdjsonRecords(text: string): Result<{ headers: string[]; rows: (string | number | boolean | null)[][] }> {
  const lines = text
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    return err('INVALID_PARAMS', 'NDJSON input contains no records');
  }
  const items: Record<string, unknown>[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(lines[i]!);
    } catch {
      return err('INVALID_PARAMS', `Invalid JSON on NDJSON line ${i + 1}`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return err('INVALID_PARAMS', `NDJSON line ${i + 1} must be a JSON object`);
    }
    items.push(parsed as Record<string, unknown>);
  }
  const rawKeys = Object.keys(items[0]!);
  if (rawKeys.length === 0) {
    return err('INVALID_PARAMS', 'NDJSON records contain no fields');
  }
  const rows = items.map((rec) =>
    rawKeys.map((k) => {
      const v = rec[k];
      if (v === null || v === undefined) return null;
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
      return JSON.stringify(v);
    }),
  );
  return ok({ headers: rawKeys, rows });
}
