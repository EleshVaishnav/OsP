/**
 * Built-in certified HTTP / Webhook external adapter (src/adapters/http.ts).
 * Uses Node 24+ native fetch + AbortController timeout (zero external deps).
 * Enforces:
 *   - Explicit allowedOrigins egress allowlist (fail-closed SSRF guard).
 *   - Idempotency-Key header for `idempotent` tier (I2).
 *   - If-Match ETag header when supportsNativeCas === true.
 *   - Distinct read-only auth header + correlationTokenField GET probe for
 *     `reconcilable_read_after_write` tier (I2 / I5).
 *   - Honest ambiguous status mapping (timeouts / 5xx -> timeout, never fake ack).
 */

import {
  err,
  ok,
  type AdapterWriteTier,
  type Result,
} from '../contract/index.js';
import {
  validateAdapterRegistration,
  type AdapterSpec,
  type ExternalWriteOutcome,
  type ReadOnlyProbeOutcome,
  type WritebackRequest,
} from './index.js';

export interface HttpAdapterConfig {
  readonly adapterName: string;
  readonly tier: Exclude<AdapterWriteTier, 'local_only'>;
  readonly baseUrl: string;
  /** Explicit allowlist of permitted origins (e.g. ['https://erp.internal']). */
  readonly allowedOrigins: readonly string[];
  readonly mutationMethod?: 'POST' | 'PUT' | 'PATCH';
  /** Path builder relative to baseUrl for mutations. */
  readonly buildMutationPath: (req: WritebackRequest) => string;
  /** Path builder relative to baseUrl for strictly read-only GET probes. */
  readonly buildProbePath?: (args: { entityType: string; entityId: string; correlationId: string }) => string;
  readonly supportsNativeCas?: boolean;
  readonly correlationTokenField?: string;
  /** Write credential Authorization header value (e.g. 'Bearer ...'). */
  readonly writeAuthHeader: string;
  /** Distinct read-only credential Authorization header value (required for reconcilable tier). */
  readonly readOnlyAuthHeader?: string;
  readonly timeoutMs?: number;
  /** Optional custom fetch for testing. */
  readonly fetchImpl?: typeof fetch;
}

function normalizeOrigin(rawUrl: string): Result<string> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return err('INVALID_PARAMS', `Invalid HTTP adapter baseUrl "${rawUrl}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return err('INVALID_PARAMS', `Unsupported protocol "${parsed.protocol}" (only http/https allowed)`);
  }
  return ok(parsed.origin);
}

function resolveAllowedUrl(
  baseUrl: string,
  relPath: string,
  allowedOrigins: ReadonlySet<string>,
): Result<string> {
  let target: URL;
  try {
    target = new URL(relPath, baseUrl);
  } catch {
    return err('INVALID_PARAMS', `Invalid target path "${relPath}"`);
  }
  if (!allowedOrigins.has(target.origin)) {
    return err('FORBIDDEN', `Target origin "${target.origin}" is outside adapter allowedOrigins`);
  }
  return ok(target.toString());
}

async function fetchWithTimeout(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export function createHttpAdapter(config: HttpAdapterConfig): Result<AdapterSpec> {
  if (!config.allowedOrigins || config.allowedOrigins.length === 0) {
    return err('INVALID_PARAMS', 'HttpAdapterConfig must specify non-empty allowedOrigins');
  }
  if (!config.writeAuthHeader.trim()) {
    return err('UNAUTHORIZED', 'HttpAdapterConfig requires non-empty writeAuthHeader');
  }
  const baseOrigin = normalizeOrigin(config.baseUrl);
  if (!baseOrigin.ok) return baseOrigin;

  const allowedSet = new Set<string>();
  for (const o of config.allowedOrigins) {
    const parsed = normalizeOrigin(o);
    if (!parsed.ok) return parsed;
    allowedSet.add(parsed.value);
  }
  if (!allowedSet.has(baseOrigin.value)) {
    return err('FORBIDDEN', `baseUrl origin "${baseOrigin.value}" must be included in allowedOrigins`);
  }

  if (config.tier === 'reconcilable_read_after_write') {
    if (!config.readOnlyAuthHeader?.trim()) {
      return err('UNAUTHORIZED', 'reconcilable_read_after_write requires readOnlyAuthHeader (I5)');
    }
    if (config.readOnlyAuthHeader === config.writeAuthHeader) {
      return err(
        'UNAUTHORIZED',
        'readOnlyAuthHeader must differ from writeAuthHeader (least-privilege I5)',
      );
    }
    if (!config.buildProbePath) {
      return err('NO_WRITEBACK_ADAPTER', 'reconcilable_read_after_write requires buildProbePath');
    }
  }

  const fetchImpl = config.fetchImpl ?? fetch;
  const timeoutMs = config.timeoutMs ?? 5000;
  const method = config.mutationMethod ?? 'PATCH';
  const supportsCas = config.supportsNativeCas ?? false;

  const applyExternalMutation = async (req: WritebackRequest): Promise<ExternalWriteOutcome> => {
    const urlRes = resolveAllowedUrl(config.baseUrl, config.buildMutationPath(req), allowedSet);
    if (!urlRes.ok) {
      return { status: 'refused', code: urlRes.error.code, message: urlRes.error.message };
    }

    const headers: Record<string, string> = {
      'content-type': 'application/json',
      authorization: config.writeAuthHeader,
      'x-visra-action-id': req.actionId,
      'x-visra-correlation-id': req.correlationId,
    };
    if (config.tier === 'idempotent') {
      headers['idempotency-key'] = req.idempotencyKey;
    }
    if (supportsCas && req.expectedRemoteVersion) {
      headers['if-match'] = req.expectedRemoteVersion;
    }

    const bodyData =
      req.effect.kind === 'modify_source'
        ? { ...req.effect.changes }
        : { ...req.effect.data };
    if (config.correlationTokenField) {
      bodyData[config.correlationTokenField] = req.correlationId;
    }

    let res: Response;
    try {
      res = await fetchWithTimeout(
        fetchImpl,
        urlRes.value,
        { method, headers, body: JSON.stringify(bodyData) },
        timeoutMs,
      );
    } catch (e) {
      return {
        status: 'timeout',
        message: e instanceof Error ? e.message : 'Network error or request aborted',
      };
    }

    if (res.ok) {
      const etag = res.headers.get('etag') ?? undefined;
      return {
        status: 'acked',
        ...(etag ? { remoteVersion: etag } : {}),
        correlationId: req.correlationId,
      };
    }
    if (res.status === 412 || res.status === 409) {
      return { status: 'drift_conflict', message: `Remote returned HTTP ${res.status}` };
    }
    if (res.status === 429) {
      return { status: 'transient_error', message: 'Remote rate-limited (HTTP 429)' };
    }
    // 408 / 5xx are ambiguous — mutation might have landed remotely before error response.
    if (res.status === 408 || res.status >= 500) {
      return { status: 'timeout', message: `Ambiguous remote HTTP ${res.status}` };
    }
    const detail = await res.text().catch(() => '');
    return {
      status: 'refused',
      code: `HTTP_${res.status}`,
      message: detail.slice(0, 240) || `Remote refused with HTTP ${res.status}`,
    };
  };

  const readOnlyProbe =
    config.tier === 'reconcilable_read_after_write' && config.buildProbePath && config.correlationTokenField
      ? async (args: {
          readonly entityType: string;
          readonly entityId: string;
          readonly correlationId: string;
        }): Promise<ReadOnlyProbeOutcome> => {
          const urlRes = resolveAllowedUrl(
            config.baseUrl,
            config.buildProbePath!(args),
            allowedSet,
          );
          if (!urlRes.ok) {
            return { status: 'ambiguous_or_error', message: urlRes.error.message };
          }
          let res: Response;
          try {
            res = await fetchWithTimeout(
              fetchImpl,
              urlRes.value,
              {
                method: 'GET',
                headers: {
                  accept: 'application/json',
                  authorization: config.readOnlyAuthHeader!,
                },
              },
              timeoutMs,
            );
          } catch (e) {
            return {
              status: 'ambiguous_or_error',
              message: e instanceof Error ? e.message : 'Probe network error',
            };
          }
          if (!res.ok) {
            return {
              status: 'ambiguous_or_error',
              message: `Read-only probe returned HTTP ${res.status}`,
            };
          }
          let json: Record<string, unknown>;
          try {
            json = (await res.json()) as Record<string, unknown>;
          } catch {
            return { status: 'ambiguous_or_error', message: 'Probe returned non-JSON payload' };
          }
          const observed = json[config.correlationTokenField!];
          const etag = res.headers.get('etag') ?? undefined;
          if (observed === args.correlationId) {
            return {
              status: 'correlation_present',
              ...(etag ? { remoteVersion: etag } : {}),
            };
          }
          if (observed === undefined || observed === null || observed === '') {
            return {
              status: 'correlation_absent_final',
              ...(etag ? { remoteVersion: etag } : {}),
            };
          }
          return {
            status: 'correlation_mismatch_overwritten',
            observedCorrelationId: String(observed),
          };
        }
      : undefined;

  const spec: AdapterSpec = {
    adapterName: config.adapterName,
    tier: config.tier,
    supportsNativeCas: supportsCas,
    ...(config.correlationTokenField ? { correlationTokenField: config.correlationTokenField } : {}),
    writeCredentialRef: `http_write:${config.adapterName}`,
    ...(config.readOnlyAuthHeader ? { readOnlyCredentialRef: `http_ro:${config.adapterName}` } : {}),
    applyExternalMutation,
    ...(readOnlyProbe ? { readOnlyProbe } : {}),
  };

  return validateAdapterRegistration(spec);
}
