/**
 * Visra production entrypoint (ADR-0004):
 *   node dist/src/main.js --role=server | worker | mcp | reconciler | cli
 *
 * Fail-closed startup (zero default secrets/passwords), separate write & read-only Postgres pools,
 * optional read-replica routing, leader-elected reconciler, SKIP LOCKED worker, probes & /metrics.
 */

import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import pg from 'pg';
import {
  err,
  type ActionTypeDef,
  type JsonObject,
  type JsonValue,
  type LinkTypeDef,
  type ObjectTypeDef,
  type RefusalCode,
} from './contract/index.js';
import { evaluatePredicateOnRow, type DelegatedToken, type VisibilityPolicyRegistry } from './policy/index.js';
import { assertStrongSigningKey, signDelegatedToken, verifySignedToken } from './policy/token.js';
import { OidcJwtVerifier, resolveOidcConfigFromEnv } from './policy/oidc.js';
import { resolveS3ConfigFromEnv, type S3ConnectorConfig } from './storage/s3.js';
import { buildBoundedAggregateSql, buildBoundedSelectSql, type BoundedSearchRequest } from './query/index.js';
import { asTxPool, PgLedgerStore, PgRevocationLookup } from './ledger/pg-store.js';
import {
  createStructuredLogger,
  createTraceContext,
  formatTraceparent,
  type LogLevel,
  type StructuredLogger,
} from './observability/index.js';
import {
  createHttpMetricsCounter,
  formatPrometheusMetrics,
  PgClusterCoordinator,
  PgJobQueue,
  ReadReplicaRouter,
  type HttpMetricsCounter,
} from './cluster/index.js';
import { PgApprovalStore } from './ledger/approvals.js';
import { PgOntologyGraph } from './ontology/graph.js';
import { PgPipelineEngine } from './pipelines/index.js';
import { DuckDbLakehouse, resolveLakehouseDirFromEnv } from './lakehouse/index.js';
import { PgSavedViewsStore } from './views/index.js';
import { scaffoldStarterBundle } from './scaffold/index.js';
import { createHttpAipClient, resolveAipConfigFromEnv, VisraAipEngine } from './aip/index.js';
import { PgStagingStore } from './staging/pg-staging.js';
import { exportContractIr } from './export/index.js';
import { loadDomainBundleFromPath, type ValidatedDomainBundle } from './loader.js';
import type { ExecutionEnvelope, HumanApprovalGrant } from './taint/index.js';

const { Pool } = pg;

type VisraRole = 'server' | 'worker' | 'mcp' | 'reconciler' | 'cli';

const MAX_BODY_BYTES = 256 * 1024;
const PROCESS_STARTED_AT_MS = Date.now();

export interface VisraServerContext {
  readonly ledger: PgLedgerStore;
  readonly staging: PgStagingStore;
  readonly approvals?: PgApprovalStore;
  readonly graph?: PgOntologyGraph;
  readonly pipelines?: PgPipelineEngine;
  readonly lakehouse?: DuckDbLakehouse;
  readonly views?: PgSavedViewsStore;
  readonly aip?: VisraAipEngine;
  readonly cluster?: PgClusterCoordinator;
  readonly jobQueue?: PgJobQueue;
  readonly metricsToken?: string;
  readonly metricsCounter?: HttpMetricsCounter;
  readonly logger?: StructuredLogger;
  readonly oidcVerifier?: OidcJwtVerifier;
  readonly s3Config?: S3ConnectorConfig;
  readonly readReplicaCount?: number;
  readonly connectorAllowedOrigins?: readonly string[];
  readonly objectTypes: ReadonlyMap<string, ObjectTypeDef>;
  readonly actionTypes: ReadonlyMap<string, ActionTypeDef>;
  readonly policies: VisibilityPolicyRegistry;
  readonly signingKey: string;
  readonly revocation: PgRevocationLookup;
  readonly pingHealth?: () => Promise<boolean>;
  readonly nowIso?: () => string;
}

function safeTokenMatch(provided: string | undefined, expected: string | undefined): boolean {
  if (!provided || !expected) return false;
  const h1 = createHash('sha256').update(provided).digest();
  const h2 = createHash('sha256').update(expected).digest();
  return timingSafeEqual(h1, h2);
}

function statusForRefusal(code: RefusalCode): number {
  switch (code) {
    case 'UNAUTHORIZED':
    case 'TOKEN_EXPIRED':
    case 'TOKEN_REVOKED':
      return 401;
    case 'FORBIDDEN':
    case 'MISSING_POLICY':
    case 'HUMAN_APPROVAL_REQUIRED':
    case 'APPROVAL_PLAN_MISMATCH':
      return 403;
    case 'TARGET_NOT_FOUND':
      return 404;
    case 'ENTITY_WRITE_FENCED':
      return 409;
    default:
      return 400;
  }
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown> | undefined> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('PAYLOAD_TOO_LARGE');
    }
    chunks.push(buf);
  }
  if (total === 0) return {};
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return undefined;
  }
  return parsed as Record<string, unknown>;
}

function extractBearer(req: http.IncomingMessage): string | undefined {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice('Bearer '.length).trim();
}

/**
 * Reusable real HTTP handler (exported for live node:http integration tests).
 */
async function verifyBearerToken(
  rawToken: string | undefined,
  ctx: VisraServerContext,
  nowIso: string,
) {
  if (rawToken && !rawToken.startsWith('v1.') && ctx.oidcVerifier) {
    return ctx.oidcVerifier.verifyJwt(rawToken, nowIso);
  }
  return verifySignedToken(rawToken, ctx.signingKey, nowIso);
}

export function createVisraHttpHandler(ctx: VisraServerContext): http.RequestListener {
  const now = (): string => (ctx.nowIso ? ctx.nowIso() : new Date().toISOString());
  const counter = ctx.metricsCounter ?? createHttpMetricsCounter();

  return async (req, res) => {
    const startMs = Date.now();
    const method = req.method ?? 'GET';
    const url = new URL(req.url ?? '/', 'http://localhost');
    const segments = url.pathname.split('/').filter(Boolean);
    const traceHeader = typeof req.headers['traceparent'] === 'string' ? req.headers['traceparent'] : undefined;
    const trace = createTraceContext(traceHeader);
    res.setHeader('traceparent', formatTraceparent(trace));
    res.setHeader('x-trace-id', trace.traceId);
    res.once('finish', () => {
      counter.record(res.statusCode);
      if (ctx.logger) {
        ctx.logger.info(
          'http_request',
          { method, path: url.pathname, status: res.statusCode, durationMs: Date.now() - startMs },
          trace,
        );
      }
    });

    try {
      // Static Operator Console UI (strict CSP, zero inline scripts/styles).
      if (method === 'GET' && (url.pathname === '/ui' || url.pathname === '/ui/')) {
        const html = await fs.readFile(path.resolve(process.cwd(), 'ui/index.html'));
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy':
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
          'x-content-type-options': 'nosniff',
        });
        res.end(html);
        return;
      }
      if (method === 'GET' && url.pathname === '/ui/app.js') {
        const js = await fs.readFile(path.resolve(process.cwd(), 'ui/app.js'));
        res.writeHead(200, {
          'content-type': 'application/javascript; charset=utf-8',
          'x-content-type-options': 'nosniff',
        });
        res.end(js);
        return;
      }
      if (method === 'GET' && url.pathname === '/ui/styles.css') {
        const css = await fs.readFile(path.resolve(process.cwd(), 'ui/styles.css'));
        res.writeHead(200, {
          'content-type': 'text/css; charset=utf-8',
          'x-content-type-options': 'nosniff',
        });
        res.end(css);
        return;
      }

      if (method === 'GET' && url.pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }

      // Health & Kubernetes liveness/readiness probes (unauthenticated).
      if (method === 'GET' && url.pathname === '/healthz') {
        sendJson(res, 200, { status: 'ok', service: 'visra', version: '1.1.0' });
        return;
      }
      if (method === 'GET' && (url.pathname === '/health' || url.pathname === '/readyz')) {
        const dbOk = ctx.pingHealth ? await ctx.pingHealth() : true;
        sendJson(res, dbOk ? 200 : 503, { status: dbOk ? 'ok' : 'degraded', service: 'visra', version: '1.1.0' });
        return;
      }

      // Prometheus /metrics (fail-closed: requires VISRA_METRICS_TOKEN or admin/visra_operator Bearer token).
      if (method === 'GET' && url.pathname === '/metrics') {
        const rawMetricsBearer = extractBearer(req);
        let authorized = safeTokenMatch(rawMetricsBearer, ctx.metricsToken);
        if (!authorized && rawMetricsBearer) {
          const v = await verifyBearerToken(rawMetricsBearer, ctx, now());
          if (
            v.ok &&
            !(await ctx.revocation.isRevoked(v.value.tokenId)) &&
            (v.value.roles.includes('admin') || v.value.roles.includes('visra_operator'))
          ) {
            authorized = true;
          }
        }
        if (!authorized) {
          sendJson(res, 401, err('UNAUTHORIZED', 'Valid metrics token or admin/visra_operator Bearer token required'));
          return;
        }
        const snapshot = ctx.cluster
          ? await ctx.cluster.getStatusSnapshot()
          : {
              activeNodes: 1,
              staleNodes: 0,
              nodes: [],
              leases: [],
              jobCounts: { QUEUED: 0, LEASED: 0, SUCCEEDED: 0, FAILED: 0, DEAD_LETTER: 0 },
              fencedEntities: 0,
            };
        const text = formatPrometheusMetrics({
          uptimeSeconds: (Date.now() - PROCESS_STARTED_AT_MS) / 1000,
          httpCounts: counter.getCounts(),
          snapshot,
          replicaCount: ctx.readReplicaCount ?? 0,
        });
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' });
        res.end(text);
        return;
      }

      // Every other endpoint requires a cryptographically verified, non-expired, non-revoked token (HMAC or OIDC RS256).
      const rawToken = extractBearer(req);
      const verified = await verifyBearerToken(rawToken, ctx, now());
      if (!verified.ok) {
        sendJson(res, statusForRefusal(verified.error.code), verified);
        return;
      }
      if (await ctx.revocation.isRevoked(verified.value.tokenId)) {
        sendJson(res, 401, err('TOKEN_REVOKED', `Token "${verified.value.tokenId}" has been revoked`));
        return;
      }
      const token: DelegatedToken = verified.value;

      // GET /api/v1/schema (Workspace discovery: actor metadata + registered Object/Action definitions)
      if (method === 'GET' && url.pathname === '/api/v1/schema') {
        const objectTypes = Array.from(ctx.objectTypes.values()).map((ot) => ({
          typeName: ot.typeName,
          primaryKey: ot.primaryKey,
          markingFields: ot.markingFields,
          fields: Object.values(ot.fields).map((f) => ({
            name: f.name,
            type: f.type,
            ownership: f.ownership,
            nullable: f.nullable,
            required: f.required,
            isPrimaryKey: f.isPrimaryKey === true,
            ...(f.enumValues ? { enumValues: f.enumValues } : {}),
          })),
        }));
        const actionTypes = Array.from(ctx.actionTypes.values()).map((at) => ({
          actionName: at.actionName,
          targetType: at.targetType,
          targetParam: at.targetParam,
          adapterTier: at.adapterTier,
          impact: at.impact,
          requiredRoles: at.requiredRoles,
          params: Object.values(at.params).map((p) => ({
            name: p.name,
            type: p.type,
            nullable: p.nullable,
            required: p.required,
            ...(p.enumValues ? { enumValues: p.enumValues } : {}),
          })),
        }));
        sendJson(res, 200, {
          ok: true,
          value: {
            version: '1.1.0',
            actor: {
              actorId: token.actorId,
              roles: token.roles,
              attributes: token.attributes,
              expiresAtIso: token.expiresAtIso,
            },
            objectTypes,
            actionTypes,
            connectorAllowedOriginsCount: (ctx.connectorAllowedOrigins ?? []).length,
            ...(ctx.aip ? { aip: ctx.aip.getProviderInfo() } : {}),
            features: {
              graph: Boolean(ctx.graph),
              pipelines: Boolean(ctx.pipelines),
              lakehouse: Boolean(ctx.lakehouse),
              views: Boolean(ctx.views),
              approvals: Boolean(ctx.approvals),
              aip: Boolean(ctx.aip),
              cluster: Boolean(ctx.cluster && ctx.jobQueue),
              s3: Boolean(ctx.s3Config),
              oidc: Boolean(ctx.oidcVerifier),
            },
          },
        });
        return;
      }

      // GET /api/v1/objects/:type/:pk
      if (
        method === 'GET' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'objects'
      ) {
        const entityType = decodeURIComponent(segments[3] ?? '');
        const entityId = decodeURIComponent(segments[4] ?? '');
        const found = await ctx.ledger.getVisibleObject(entityType, entityId, token);
        if (!found) {
          sendJson(res, 404, err('TARGET_NOT_FOUND', `Target "${entityType}:${entityId}" not found`));
          return;
        }
        sendJson(res, 200, { ok: true, value: found });
        return;
      }

      // POST /api/v1/objects/:type/search
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'objects' &&
        segments[4] === 'search'
      ) {
        const entityType = decodeURIComponent(segments[3] ?? '');
        const objectDef = ctx.objectTypes.get(entityType);
        if (!objectDef) {
          sendJson(res, 404, err('TARGET_NOT_FOUND', `Object type "${entityType}" not found`));
          return;
        }
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const searchReq: BoundedSearchRequest = {
          filters: Array.isArray(body['filters']) ? (body['filters'] as BoundedSearchRequest['filters']) : [],
          ...(typeof body['limit'] === 'number' ? { limit: body['limit'] } : {}),
          ...(typeof body['cursorPk'] === 'string' ? { cursorPk: body['cursorPk'] } : {}),
          ...(typeof body['orderBy'] === 'string' ? { orderBy: body['orderBy'] } : {}),
          ...(body['direction'] === 'asc' || body['direction'] === 'desc'
            ? { direction: body['direction'] }
            : {}),
          includePendingLockHint: body['includePendingLockHint'] === true,
        };
        const policy = ctx.policies.getPolicy(entityType, token);
        const built = buildBoundedSelectSql(objectDef, policy, token, searchReq);
        if (!built.ok) {
          sendJson(res, statusForRefusal(built.error.code), built);
          return;
        }
        const rows = await ctx.ledger.runSafeReadQuery(built.value.sql, built.value.params);
        const hasMore = rows.length > built.value.appliedLimit;
        const page = hasMore ? rows.slice(0, built.value.appliedLimit) : rows;
        const countRows = await ctx.ledger.runSafeReadQuery<{ total_count: string | number }>(
          built.value.countSql,
          built.value.countParams,
        );
        sendJson(res, 200, {
          ok: true,
          value: {
            items: page,
            hasMore,
            totalVisibleCount: Number(countRows[0]?.total_count ?? 0),
          },
        });
        return;
      }

      // POST /api/v1/objects/:type/aggregate (visibility-scoped GROUP BY COUNT)
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'objects' &&
        segments[4] === 'aggregate'
      ) {
        const entityType = decodeURIComponent(segments[3] ?? '');
        const objectDef = ctx.objectTypes.get(entityType);
        if (!objectDef) {
          sendJson(res, 404, err('TARGET_NOT_FOUND', `Object type "${entityType}" not found`));
          return;
        }
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const groupByField = typeof body['groupBy'] === 'string' ? body['groupBy'] : '';
        const policy = ctx.policies.getPolicy(entityType, token);
        const built = buildBoundedAggregateSql(
          objectDef,
          policy,
          token,
          groupByField,
          typeof body['maxBuckets'] === 'number' ? body['maxBuckets'] : undefined,
        );
        if (!built.ok) {
          sendJson(res, statusForRefusal(built.error.code), built);
          return;
        }
        const [bucketRows, totalRows] = await Promise.all([
          ctx.ledger.runSafeReadQuery<{ bucket: string; count: string | number }>(built.value.sql, built.value.params),
          ctx.ledger.runSafeReadQuery<{ total_count: string | number }>(built.value.totalSql, built.value.totalParams),
        ]);
        sendJson(res, 200, {
          ok: true,
          value: {
            entityType,
            groupBy: groupByField,
            totalVisibleCount: Number(totalRows[0]?.total_count ?? 0),
            buckets: bucketRows.map((r) => ({ bucket: String(r.bucket), count: Number(r.count) })),
          },
        });
        return;
      }

      // POST /api/v1/actions/:name/execute
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'actions' &&
        segments[4] === 'execute'
      ) {
        const actionName = decodeURIComponent(segments[3] ?? '');
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const idempotencyKey = body['idempotencyKey'];
        if (typeof idempotencyKey !== 'string' || !idempotencyKey.trim()) {
          sendJson(res, 400, err('INVALID_PARAMS', 'idempotencyKey is required'));
          return;
        }
        const params =
          body['params'] && typeof body['params'] === 'object' && !Array.isArray(body['params'])
            ? (body['params'] as Record<string, unknown>)
            : {};
        const envRaw = body['envelope'] as Partial<ExecutionEnvelope> | undefined;
        // Fail-closed taint envelope default: if caller omits envelope, assume untrusted agent.
        const envelope: ExecutionEnvelope = {
          touchedUntrustedFreeText: envRaw?.touchedUntrustedFreeText ?? true,
          touchedExternalDocs: envRaw?.touchedExternalDocs ?? false,
          isAgentCaller: envRaw?.isAgentCaller ?? true,
          taintSources: Array.isArray(envRaw?.taintSources)
            ? envRaw.taintSources.filter((s): s is string => typeof s === 'string')
            : ['unspecified_caller_envelope'],
        };
        let resolvedApproval = body['humanApproval'] as HumanApprovalGrant | undefined;
        if (!resolvedApproval && typeof body['approvalId'] === 'string' && ctx.approvals) {
          const loadedGrant = await ctx.approvals.getApprovedGrant(body['approvalId'], token, now());
          if (!loadedGrant.ok) {
            sendJson(res, statusForRefusal(loadedGrant.error.code), loadedGrant);
            return;
          }
          resolvedApproval = loadedGrant.value;
        }
        const result = await ctx.ledger.execute({
          actionName,
          idempotencyKey,
          params,
          token,
          envelope,
          ...(resolvedApproval ? { humanApproval: resolvedApproval } : {}),
          ...(typeof body['expectedRemoteVersion'] === 'string'
            ? { expectedRemoteVersion: body['expectedRemoteVersion'] }
            : {}),
          ...(body['zone'] === 'staging' || body['zone'] === 'production' ? { zone: body['zone'] } : {}),
        });
        if (!result.ok) {
          sendJson(res, statusForRefusal(result.error.code), result);
          return;
        }
        sendJson(res, 200, result);
        return;
      }

      // GET /api/v1/reconcile-queue
      if (method === 'GET' && url.pathname === '/api/v1/reconcile-queue') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        const items = await ctx.ledger.listVisibleReconcileQueue(token, limit);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // POST /api/v1/reconcile-queue/:actionId/resolve
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'reconcile-queue' &&
        segments[4] === 'resolve'
      ) {
        const actionId = decodeURIComponent(segments[3] ?? '');
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const resolution = body['resolution'];
        if (resolution !== 'APPLIED' && resolution !== 'ROLLED_BACK' && resolution !== 'DRIFT_CONFLICT') {
          sendJson(res, 400, err('INVALID_PARAMS', 'resolution must be APPLIED | ROLLED_BACK | DRIFT_CONFLICT'));
          return;
        }
        const resolved = await ctx.ledger.resolveByOperator({
          actionId,
          operatorToken: token,
          resolution,
          evidenceRef: typeof body['evidenceRef'] === 'string' ? body['evidenceRef'] : '',
        });
        sendJson(res, resolved.ok ? 200 : statusForRefusal(resolved.error.code), resolved);
        return;
      }

      // GET /api/v1/audit
      if (method === 'GET' && url.pathname === '/api/v1/audit') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        const items = await ctx.ledger.listVisibleAudit(token, limit);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // GET /api/v1/staging
      if (method === 'GET' && url.pathname === '/api/v1/staging') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        const items = await ctx.staging.listVisibleUnpromoted(token, limit);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // POST /api/v1/staging
      if (method === 'POST' && url.pathname === '/api/v1/staging') {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const created = await ctx.staging.createCandidate({
          candidateType: typeof body['candidateType'] === 'string' ? body['candidateType'] : '',
          payload: (body['payload'] as JsonObject) ?? {},
          provenanceQuote: typeof body['provenanceQuote'] === 'string' ? body['provenanceQuote'] : '',
          sourceUri: typeof body['sourceUri'] === 'string' ? body['sourceUri'] : '',
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          nowIso: now(),
        });
        sendJson(res, created.ok ? 201 : statusForRefusal(created.error.code), created);
        return;
      }

      // PATCH /api/v1/staging/:id/retype
      if (
        method === 'PATCH' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'staging' &&
        segments[4] === 'retype'
      ) {
        const stagingId = decodeURIComponent(segments[3] ?? '');
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const retyped = await ctx.staging.retypeCandidate({
          stagingId,
          newCandidateType: typeof body['newCandidateType'] === 'string' ? body['newCandidateType'] : '',
          token,
          nowIso: now(),
        });
        sendJson(res, retyped.ok ? 200 : statusForRefusal(retyped.error.code), retyped);
        return;
      }

      // POST /api/v1/staging/:id/promote
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'staging' &&
        segments[4] === 'promote'
      ) {
        const stagingId = decodeURIComponent(segments[3] ?? '');
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const targetTypeName = typeof body['targetType'] === 'string' ? body['targetType'] : '';
        const targetTypeDef = ctx.objectTypes.get(targetTypeName);
        if (!targetTypeDef) {
          sendJson(res, 404, err('TARGET_NOT_FOUND', `Object type "${targetTypeName}" not found`));
          return;
        }
        // Fail-closed: if caller declares agent OR omits caller type check, inspect callerChain/flag.
        const isAgentCaller =
          body['isAgentCaller'] === true || token.actorId.startsWith('agent:');
        const promoted = await ctx.staging.promoteCandidate({
          stagingId,
          targetTypeDef,
          token,
          isAgentCaller,
          nowIso: now(),
        });
        sendJson(res, promoted.ok ? 200 : statusForRefusal(promoted.error.code), promoted);
        return;
      }

      // POST /api/v1/approvals
      if (method === 'POST' && url.pathname === '/api/v1/approvals' && ctx.approvals) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const created = await ctx.approvals.createRequest({
          actionName: typeof body['actionName'] === 'string' ? body['actionName'] : '',
          idempotencyKey: typeof body['idempotencyKey'] === 'string' ? body['idempotencyKey'] : '',
          entityType: typeof body['entityType'] === 'string' ? body['entityType'] : '',
          entityId: typeof body['entityId'] === 'string' ? body['entityId'] : '',
          params: (body['params'] as JsonObject) ?? {},
          planHash: typeof body['planHash'] === 'string' ? body['planHash'] : '',
          proposedDiff: (body['proposedDiff'] as JsonObject) ?? {},
          taintReasons: Array.isArray(body['taintReasons'])
            ? body['taintReasons'].filter((r): r is string => typeof r === 'string')
            : [],
          requesterToken: token,
          visibilityMarkings: (body['visibilityMarkings'] as Readonly<Record<string, JsonValue>>) ?? {},
          ...(typeof body['ttlSeconds'] === 'number' ? { ttlSeconds: body['ttlSeconds'] } : {}),
          nowIso: now(),
        });
        sendJson(res, created.ok ? 201 : statusForRefusal(created.error.code), created);
        return;
      }

      // GET /api/v1/approvals
      if (method === 'GET' && url.pathname === '/api/v1/approvals' && ctx.approvals) {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        const items = await ctx.approvals.listVisiblePending(token, limit);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // POST /api/v1/approvals/:approvalId/decide
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'approvals' &&
        segments[4] === 'decide' &&
        ctx.approvals
      ) {
        const approvalId = decodeURIComponent(segments[3] ?? '');
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const decision = body['decision'];
        if (decision !== 'APPROVED' && decision !== 'REJECTED') {
          sendJson(res, 400, err('INVALID_PARAMS', 'decision must be APPROVED | REJECTED'));
          return;
        }
        const decided = await ctx.approvals.decideRequest({
          approvalId,
          approverToken: token,
          decision,
          decisionNote: typeof body['decisionNote'] === 'string' ? body['decisionNote'] : '',
          nowIso: now(),
        });
        sendJson(res, decided.ok ? 200 : statusForRefusal(decided.error.code), decided);
        return;
      }

      // Stage 2: POST /api/v1/ontology/links
      if (method === 'POST' && url.pathname === '/api/v1/ontology/links' && ctx.graph) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const created = await ctx.graph.createLink({
          linkName: typeof body['linkName'] === 'string' ? body['linkName'] : '',
          fromType: typeof body['fromType'] === 'string' ? body['fromType'] : '',
          fromId: typeof body['fromId'] === 'string' ? body['fromId'] : '',
          toType: typeof body['toType'] === 'string' ? body['toType'] : '',
          toId: typeof body['toId'] === 'string' ? body['toId'] : '',
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          token,
        });
        sendJson(res, created.ok ? 201 : statusForRefusal(created.error.code), created);
        return;
      }

      // Stage 2: DELETE /api/v1/ontology/links
      if (method === 'DELETE' && url.pathname === '/api/v1/ontology/links' && ctx.graph) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const deleted = await ctx.graph.deleteLink({
          linkName: typeof body['linkName'] === 'string' ? body['linkName'] : '',
          fromType: typeof body['fromType'] === 'string' ? body['fromType'] : '',
          fromId: typeof body['fromId'] === 'string' ? body['fromId'] : '',
          toType: typeof body['toType'] === 'string' ? body['toType'] : '',
          toId: typeof body['toId'] === 'string' ? body['toId'] : '',
          token,
        });
        sendJson(res, deleted.ok ? 200 : statusForRefusal(deleted.error.code), deleted);
        return;
      }

      // Stage 2: GET /api/v1/ontology/objects/:type/:pk/links/:linkName
      if (
        method === 'GET' &&
        segments.length === 8 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'ontology' &&
        segments[3] === 'objects' &&
        segments[6] === 'links' &&
        ctx.graph
      ) {
        const dirParam = url.searchParams.get('direction');
        const direction = dirParam === 'reverse' ? 'reverse' : 'forward';
        const limitRaw = url.searchParams.get('limit');
        const limitNum = limitRaw !== null ? Number(limitRaw) : undefined;
        const traversed = await ctx.graph.traverseSingleHop({
          entityType: decodeURIComponent(segments[4] ?? ''),
          entityId: decodeURIComponent(segments[5] ?? ''),
          linkName: decodeURIComponent(segments[7] ?? ''),
          direction,
          token,
          ...(limitNum !== undefined ? { limit: limitNum } : {}),
        });
        sendJson(res, traversed.ok ? 200 : statusForRefusal(traversed.error.code), traversed);
        return;
      }

      // Stage 2: POST /api/v1/ontology/traverse
      if (method === 'POST' && url.pathname === '/api/v1/ontology/traverse' && ctx.graph) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const allowedLinkNames = Array.isArray(body['allowedLinkNames'])
          ? body['allowedLinkNames'].filter((s): s is string => typeof s === 'string')
          : undefined;
        const bfs = await ctx.graph.bfsTraverse({
          startType: typeof body['startType'] === 'string' ? body['startType'] : '',
          startId: typeof body['startId'] === 'string' ? body['startId'] : '',
          ...(typeof body['maxDepth'] === 'number' ? { maxDepth: body['maxDepth'] } : {}),
          ...(typeof body['maxNodes'] === 'number' ? { maxNodes: body['maxNodes'] } : {}),
          ...(allowedLinkNames ? { allowedLinkNames } : {}),
          token,
        });
        sendJson(res, bfs.ok ? 200 : statusForRefusal(bfs.error.code), bfs);
        return;
      }

      // Stage 2: POST /api/v1/connectors/csv
      if (method === 'POST' && url.pathname === '/api/v1/connectors/csv' && ctx.pipelines) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const ingested = await ctx.pipelines.ingestCsv({
          datasetName: typeof body['datasetName'] === 'string' ? body['datasetName'] : '',
          csvText: typeof body['csvText'] === 'string' ? body['csvText'] : '',
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          token,
        });
        sendJson(res, ingested.ok ? 201 : statusForRefusal(ingested.error.code), ingested);
        return;
      }

      // Stage 2: POST /api/v1/connectors/rest (SSRF-guarded via VISRA_CONNECTOR_ALLOWED_ORIGINS)
      if (method === 'POST' && url.pathname === '/api/v1/connectors/rest' && ctx.pipelines) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const ingested = await ctx.pipelines.ingestRestJson({
          datasetName: typeof body['datasetName'] === 'string' ? body['datasetName'] : '',
          url: typeof body['url'] === 'string' ? body['url'] : '',
          allowedOrigins: ctx.connectorAllowedOrigins ?? [],
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          ...(typeof body['timeoutMs'] === 'number' ? { timeoutMs: body['timeoutMs'] } : {}),
          token,
        });
        sendJson(res, ingested.ok ? 201 : statusForRefusal(ingested.error.code), ingested);
        return;
      }

      // Layer 3 (v1.0.0): POST /api/v1/connectors/s3 (SigV4 object storage connector)
      if (method === 'POST' && url.pathname === '/api/v1/connectors/s3' && ctx.pipelines) {
        if (!ctx.s3Config) {
          sendJson(
            res,
            503,
            err('MISSING_POLICY', 'S3 connector is not configured. Set VISRA_S3_ENDPOINT, VISRA_S3_ACCESS_KEY_ID, VISRA_S3_SECRET_ACCESS_KEY, and VISRA_S3_ALLOWED_ORIGINS.'),
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const fmt = body['format'];
        if (fmt !== 'csv' && fmt !== 'json' && fmt !== 'ndjson') {
          sendJson(res, 400, err('INVALID_PARAMS', 'format must be csv | json | ndjson'));
          return;
        }
        const ingested = await ctx.pipelines.ingestS3Object({
          datasetName: typeof body['datasetName'] === 'string' ? body['datasetName'] : '',
          bucket: typeof body['bucket'] === 'string' ? body['bucket'] : '',
          key: typeof body['key'] === 'string' ? body['key'] : '',
          format: fmt,
          s3Config: ctx.s3Config,
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          token,
        });
        sendJson(res, ingested.ok ? 201 : statusForRefusal(ingested.error.code), ingested);
        return;
      }

      // v0.6.0: POST /api/v1/connectors/postgres (read-only visra_ro table snapshot; blocks visra_*)
      if (method === 'POST' && url.pathname === '/api/v1/connectors/postgres' && ctx.pipelines) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const ingested = await ctx.pipelines.ingestPostgresTable({
          datasetName: typeof body['datasetName'] === 'string' ? body['datasetName'] : '',
          sourceTable: typeof body['sourceTable'] === 'string' ? body['sourceTable'] : '',
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          ...(typeof body['maxRows'] === 'number' ? { maxRows: body['maxRows'] } : {}),
          token,
        });
        sendJson(res, ingested.ok ? 201 : statusForRefusal(ingested.error.code), ingested);
        return;
      }

      // v0.6.0: GET /api/v1/views
      if (method === 'GET' && url.pathname === '/api/v1/views' && ctx.views) {
        const kindParam = url.searchParams.get('kind');
        const kind = kindParam === 'explorer' || kindParam === 'analytics' ? kindParam : undefined;
        const limitRaw = url.searchParams.get('limit');
        const items = await ctx.views.listViews(token, kind, limitRaw !== null ? Number(limitRaw) : 50);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // v0.6.0: POST /api/v1/views
      if (method === 'POST' && url.pathname === '/api/v1/views' && ctx.views) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const created = await ctx.views.createView({
          name: typeof body['name'] === 'string' ? body['name'] : '',
          kind: body['kind'] === 'analytics' ? 'analytics' : 'explorer',
          config: (body['config'] as JsonObject) ?? {},
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          token,
        });
        sendJson(res, created.ok ? 201 : statusForRefusal(created.error.code), created);
        return;
      }

      // v0.6.0: DELETE /api/v1/views/:viewId
      if (
        method === 'DELETE' &&
        segments.length === 4 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'views' &&
        ctx.views
      ) {
        const viewId = decodeURIComponent(segments[3] ?? '');
        const deleted = await ctx.views.deleteView({ viewId, token });
        sendJson(res, deleted.ok ? 200 : statusForRefusal(deleted.error.code), deleted);
        return;
      }

      // Stage 2/3: GET /api/v1/datasets
      if (method === 'GET' && url.pathname === '/api/v1/datasets' && ctx.pipelines) {
        const items = await ctx.pipelines.listDatasets(token);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // Stage 3: GET /api/v1/datasets/:name/rows
      if (
        method === 'GET' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'datasets' &&
        segments[4] === 'rows' &&
        ctx.pipelines
      ) {
        const datasetName = decodeURIComponent(segments[3] ?? '');
        const limitRaw = url.searchParams.get('limit');
        const preview = await ctx.pipelines.previewDatasetRows({
          datasetName,
          token,
          ...(limitRaw !== null ? { limit: Number(limitRaw) } : {}),
        });
        sendJson(res, preview.ok ? 200 : statusForRefusal(preview.error.code), preview);
        return;
      }

      // Stage 3: POST /api/v1/datasets/:name/aggregate
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'datasets' &&
        segments[4] === 'aggregate' &&
        ctx.pipelines
      ) {
        const datasetName = decodeURIComponent(segments[3] ?? '');
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const agg = await ctx.pipelines.aggregateDataset({
          datasetName,
          groupByColumn: typeof body['groupBy'] === 'string' ? body['groupBy'] : '',
          token,
          ...(typeof body['maxBuckets'] === 'number' ? { maxBuckets: body['maxBuckets'] } : {}),
        });
        sendJson(res, agg.ok ? 200 : statusForRefusal(agg.error.code), agg);
        return;
      }

      // Stage 3: GET /api/v1/pipelines
      if (method === 'GET' && url.pathname === '/api/v1/pipelines' && ctx.pipelines) {
        const items = await ctx.pipelines.listPipelines(token);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // Stage 3: GET /api/v1/pipeline-runs
      if (method === 'GET' && url.pathname === '/api/v1/pipeline-runs' && ctx.pipelines) {
        const pipelineId = url.searchParams.get('pipelineId') ?? undefined;
        const limitRaw = url.searchParams.get('limit');
        const items = await ctx.pipelines.listPipelineRuns(
          token,
          pipelineId,
          limitRaw !== null ? Number(limitRaw) : 30,
        );
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // Stage 2: POST /api/v1/pipelines
      if (method === 'POST' && url.pathname === '/api/v1/pipelines' && ctx.pipelines) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const inputDatasets = Array.isArray(body['inputDatasets'])
          ? body['inputDatasets'].filter((s): s is string => typeof s === 'string')
          : [];
        const created = await ctx.pipelines.createPipeline({
          name: typeof body['name'] === 'string' ? body['name'] : '',
          inputDatasets,
          outputDatasetName: typeof body['outputDatasetName'] === 'string' ? body['outputDatasetName'] : '',
          selectSql: typeof body['selectSql'] === 'string' ? body['selectSql'] : '',
          visibilityMarkings: (body['visibilityMarkings'] as JsonObject) ?? {},
          token,
        });
        sendJson(res, created.ok ? 201 : statusForRefusal(created.error.code), created);
        return;
      }

      // Stage 2: POST /api/v1/pipelines/:id/run
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'pipelines' &&
        segments[4] === 'run' &&
        ctx.pipelines
      ) {
        const pipelineId = decodeURIComponent(segments[3] ?? '');
        const run = await ctx.pipelines.runPipeline({ pipelineId, token });
        sendJson(res, run.ok ? 200 : statusForRefusal(run.error.code), run);
        return;
      }

      // Layer 1 (v0.7.0): POST /api/v1/pipelines/:id/enqueue
      if (
        method === 'POST' &&
        segments.length === 5 &&
        segments[0] === 'api' &&
        segments[1] === 'v1' &&
        segments[2] === 'pipelines' &&
        segments[4] === 'enqueue' &&
        ctx.pipelines &&
        ctx.jobQueue
      ) {
        const pipelineId = decodeURIComponent(segments[3] ?? '');
        const visiblePip = (await ctx.pipelines.listPipelines(token)).find((p) => p.pipelineId === pipelineId);
        if (!visiblePip) {
          sendJson(res, 404, err('TARGET_NOT_FOUND', `Pipeline "${pipelineId}" not found`));
          return;
        }
        const enqueued = await ctx.jobQueue.enqueue({
          kind: 'pipeline_run',
          payload: { pipelineId },
          visibilityMarkings: visiblePip.visibilityMarkings as JsonObject,
          token,
        });
        sendJson(res, enqueued.ok ? 202 : statusForRefusal(enqueued.error.code), enqueued);
        return;
      }

      // Layer 1 (v0.7.0): GET /api/v1/cluster/status (admin / visra_operator only)
      if (method === 'GET' && url.pathname === '/api/v1/cluster/status' && ctx.cluster) {
        if (!token.roles.includes('admin') && !token.roles.includes('visra_operator')) {
          sendJson(res, 403, err('FORBIDDEN', 'admin or visra_operator role required'));
          return;
        }
        const snapshot = await ctx.cluster.getStatusSnapshot();
        sendJson(res, 200, { ok: true, value: { ...snapshot, readReplicaCount: ctx.readReplicaCount ?? 0 } });
        return;
      }

      // Layer 1 (v0.7.0): GET /api/v1/jobs
      if (method === 'GET' && url.pathname === '/api/v1/jobs' && ctx.jobQueue) {
        const limitRaw = url.searchParams.get('limit');
        const items = await ctx.jobQueue.listVisibleJobs(token, limitRaw !== null ? Number(limitRaw) : 50);
        sendJson(res, 200, { ok: true, value: items });
        return;
      }

      // Layer 1 (v0.7.0): POST /api/v1/jobs
      if (method === 'POST' && url.pathname === '/api/v1/jobs' && ctx.jobQueue) {
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const kind = body['kind'];
        if (kind !== 'pipeline_run' && kind !== 'reconcile_batch') {
          sendJson(res, 400, err('INVALID_PARAMS', 'kind must be pipeline_run | reconcile_batch'));
          return;
        }
        const payload = (body['payload'] as JsonObject) ?? {};
        let markings = (body['visibilityMarkings'] as JsonObject) ?? {};
        if (kind === 'pipeline_run' && ctx.pipelines) {
          const pipelineId = typeof payload['pipelineId'] === 'string' ? payload['pipelineId'] : '';
          const visiblePip = (await ctx.pipelines.listPipelines(token)).find((p) => p.pipelineId === pipelineId);
          if (!visiblePip) {
            sendJson(res, 404, err('TARGET_NOT_FOUND', `Pipeline "${pipelineId}" not found`));
            return;
          }
          markings = visiblePip.visibilityMarkings as JsonObject;
        }
        const enqueued = await ctx.jobQueue.enqueue({
          kind,
          payload,
          visibilityMarkings: markings,
          ...(typeof body['maxAttempts'] === 'number' ? { maxAttempts: body['maxAttempts'] } : {}),
          token,
        });
        sendJson(res, enqueued.ok ? 202 : statusForRefusal(enqueued.error.code), enqueued);
        return;
      }

      // Stage 2: GET /api/v1/lineage
      if (method === 'GET' && url.pathname === '/api/v1/lineage' && ctx.pipelines) {
        const lineage = await ctx.pipelines.getLineageGraph(token);
        sendJson(res, 200, { ok: true, value: lineage });
        return;
      }

      // v1.1.0: DuckDB + Parquet Lakehouse (operator-only; Parquet files carry no per-row Postgres markings)
      if (method === 'GET' && url.pathname === '/api/v1/lakehouse/files') {
        if (!token.roles.includes('admin') && !token.roles.includes('visra_operator')) {
          sendJson(res, 403, err('FORBIDDEN', 'admin or visra_operator role required for lakehouse access'));
          return;
        }
        if (!ctx.lakehouse || !(await ctx.lakehouse.isAvailable())) {
          sendJson(
            res,
            503,
            err('MISSING_POLICY', 'Lakehouse is not configured or @duckdb/node-api is unavailable. Set VISRA_LAKEHOUSE_DIR.'),
          );
          return;
        }
        const [status, filesRes] = await Promise.all([
          ctx.lakehouse.getStatus(),
          ctx.lakehouse.listParquetFiles(),
        ]);
        if (!filesRes.ok) {
          sendJson(res, statusForRefusal(filesRes.error.code), filesRes);
          return;
        }
        sendJson(res, 200, { ok: true, value: { status, files: filesRes.value } });
        return;
      }

      if (method === 'POST' && url.pathname === '/api/v1/lakehouse/export-dataset') {
        if (!token.roles.includes('admin') && !token.roles.includes('visra_operator')) {
          sendJson(res, 403, err('FORBIDDEN', 'admin or visra_operator role required for lakehouse export'));
          return;
        }
        if (!ctx.lakehouse || !(await ctx.lakehouse.isAvailable()) || !ctx.pipelines) {
          sendJson(
            res,
            503,
            err('MISSING_POLICY', 'Lakehouse is not configured or @duckdb/node-api is unavailable. Set VISRA_LAKEHOUSE_DIR.'),
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const datasetName = typeof body['datasetName'] === 'string' ? body['datasetName'].trim() : '';
        if (!datasetName) {
          sendJson(res, 400, err('INVALID_PARAMS', 'datasetName is required'));
          return;
        }
        const defaultFileName = `${datasetName.toLowerCase().replace(/[^a-z0-9._-]+/g, '_')}.parquet`;
        const fileName =
          typeof body['fileName'] === 'string' && body['fileName'].trim()
            ? body['fileName'].trim()
            : defaultFileName;
        const rowsRes = await ctx.pipelines.exportDatasetRows({
          datasetName,
          token,
          ...(typeof body['maxRows'] === 'number' ? { maxRows: body['maxRows'] } : {}),
        });
        if (!rowsRes.ok) {
          sendJson(res, statusForRefusal(rowsRes.error.code), rowsRes);
          return;
        }
        const exported = await ctx.lakehouse.exportRowsToParquet({
          fileName,
          headers: rowsRes.value.schema,
          rows: rowsRes.value.rows,
        });
        sendJson(res, exported.ok ? 201 : statusForRefusal(exported.error.code), exported);
        return;
      }

      if (method === 'POST' && url.pathname === '/api/v1/lakehouse/query') {
        if (!token.roles.includes('admin') && !token.roles.includes('visra_operator')) {
          sendJson(res, 403, err('FORBIDDEN', 'admin or visra_operator role required for lakehouse queries'));
          return;
        }
        if (!ctx.lakehouse || !(await ctx.lakehouse.isAvailable())) {
          sendJson(
            res,
            503,
            err('MISSING_POLICY', 'Lakehouse is not configured or @duckdb/node-api is unavailable. Set VISRA_LAKEHOUSE_DIR.'),
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const sql = typeof body['sql'] === 'string' ? body['sql'] : '';
        const queryRes = await ctx.lakehouse.runQuery({
          sql,
          ...(typeof body['limit'] === 'number' ? { limit: body['limit'] } : {}),
        });
        sendJson(res, queryRes.ok ? 200 : statusForRefusal(queryRes.error.code), queryRes);
        return;
      }

      // Stage 4: POST /api/v1/aip/ask
      if (method === 'POST' && url.pathname === '/api/v1/aip/ask') {
        if (!ctx.aip) {
          sendJson(
            res,
            503,
            err('MISSING_POLICY', 'AIP is not configured. Set VISRA_AIP_PROVIDER (and VISRA_AIP_API_KEY for remote providers).'),
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!body) {
          sendJson(res, 400, err('INVALID_PARAMS', 'Request body must be a JSON object'));
          return;
        }
        const prompt = typeof body['prompt'] === 'string' ? body['prompt'] : '';
        const run = await ctx.aip.runInvestigation({ prompt, token });
        sendJson(res, run.ok ? 200 : statusForRefusal(run.error.code), run);
        return;
      }

      // Stage 4: GET /api/v1/aip/runs
      if (method === 'GET' && url.pathname === '/api/v1/aip/runs') {
        if (!ctx.aip) {
          sendJson(res, 200, { ok: true, value: [] });
          return;
        }
        const limitRaw = url.searchParams.get('limit');
        const runs = await ctx.aip.listRuns(token, limitRaw !== null ? Number(limitRaw) : 20);
        sendJson(res, 200, { ok: true, value: runs });
        return;
      }

      // POST /api/v1/tokens/revoke
      if (method === 'POST' && url.pathname === '/api/v1/tokens/revoke') {
        if (!token.roles.includes('admin') && !token.roles.includes('visra_operator')) {
          sendJson(res, 403, err('FORBIDDEN', 'admin or visra_operator role required to revoke tokens'));
          return;
        }
        const body = await readJsonBody(req);
        const tokenId = body?.['tokenId'];
        const reason = body?.['reason'];
        if (typeof tokenId !== 'string' || !tokenId.trim() || typeof reason !== 'string' || !reason.trim()) {
          sendJson(res, 400, err('INVALID_PARAMS', 'tokenId and reason are required'));
          return;
        }
        await ctx.revocation.revoke(tokenId, reason);
        sendJson(res, 200, { ok: true, value: { tokenId, revoked: true } });
        return;
      }

      sendJson(res, 404, err('TARGET_NOT_FOUND', 'Route not found'));
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === 'PAYLOAD_TOO_LARGE') {
        sendJson(res, 413, err('INVALID_PARAMS', 'Request body exceeds 256KB limit'));
        return;
      }
      sendJson(res, 500, err('INVALID_PARAMS', 'Internal error'));
    }
  };
}

function parseRole(argv: readonly string[]): VisraRole {
  const flag = argv.find((a) => a.startsWith('--role='));
  const value = flag ? flag.slice('--role='.length) : 'server';
  if (value === 'server' || value === 'worker' || value === 'mcp' || value === 'reconciler' || value === 'cli') {
    return value;
  }
  console.error(`Invalid --role="${value}". Expected: server | worker | mcp | reconciler | cli`);
  process.exit(2);
}

function requireEnv(): {
  databaseUrl: string;
  readOnlyUrl: string;
  signingKey: string;
} {
  const required = ['DATABASE_URL', 'DATABASE_READONLY_URL', 'VISRA_TOKEN_SIGNING_KEY'] as const;
  const missing = required.filter((k) => {
    const v = process.env[k];
    return !v || v.trim() === '' || v.includes('CHANGE_ME');
  });
  if (missing.length > 0) {
    console.error(
      `Startup aborted (fail-closed): missing or placeholder env vars: ${missing.join(', ')}`,
    );
    process.exit(1);
  }
  const signingKey = process.env['VISRA_TOKEN_SIGNING_KEY'] ?? '';
  const keyCheck = assertStrongSigningKey(signingKey);
  if (!keyCheck.ok) {
    console.error(`Startup aborted (fail-closed): ${keyCheck.error.message}`);
    process.exit(1);
  }
  return {
    databaseUrl: process.env['DATABASE_URL'] ?? '',
    readOnlyUrl: process.env['DATABASE_READONLY_URL'] ?? '',
    signingKey,
  };
}

async function createRuntimeFromEnv(): Promise<{
  ctx: VisraServerContext;
  bundle: ValidatedDomainBundle;
  writePool: pg.Pool;
  readOnlyPool: pg.Pool;
}> {
  const env = requireEnv();
  const contractPath = process.env['VISRA_CONTRACT_MODULE'];
  if (!contractPath || !contractPath.trim()) {
    console.error(
      'Startup aborted (fail-closed): VISRA_CONTRACT_MODULE must point to a compiled domain contract bundle',
    );
    process.exit(1);
  }
  const loaded = await loadDomainBundleFromPath(contractPath);
  if (!loaded.ok) {
    console.error(`Startup aborted (fail-closed): ${loaded.error.code}: ${loaded.error.message}`);
    process.exit(1);
  }
  const bundle = loaded.value;
  const writePool = new Pool({ connectionString: env.databaseUrl });
  const primaryRoPool = new Pool({ connectionString: env.readOnlyUrl });
  const replicaUrls = (process.env['DATABASE_READ_REPLICA_URLS'] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const replicaPools = replicaUrls.map((connectionString) => new Pool({ connectionString }));
  const readOnlyPool = new ReadReplicaRouter(primaryRoPool, replicaPools);
  const txWritePool = asTxPool(writePool);
  const ledger = new PgLedgerStore({
    writePool: txWritePool,
    readOnlyPool,
    objectTypes: bundle.objectTypes,
    actionTypes: bundle.actionTypes,
    adapters: bundle.adapters,
    policies: bundle.policies,
    sourceReader: bundle.createSourceReader(readOnlyPool),
  });
  const staging = new PgStagingStore({
    writePool: txWritePool,
    readOnlyPool,
    policies: bundle.policies,
  });
  const approvals = new PgApprovalStore({
    writePool: txWritePool,
    readOnlyPool,
    policies: bundle.policies,
  });
  const graph = new PgOntologyGraph({
    writePool: txWritePool,
    readOnlyPool,
    policies: bundle.policies,
  });
  const pipelines = new PgPipelineEngine({
    writePool: txWritePool,
    readOnlyPool,
    policies: bundle.policies,
  });
  const views = new PgSavedViewsStore({
    writePool: txWritePool,
    readOnlyPool,
    policies: bundle.policies,
  });
  const cluster = new PgClusterCoordinator({
    writePool: txWritePool,
    readOnlyPool: primaryRoPool,
  });
  const jobQueue = new PgJobQueue({
    writePool: txWritePool,
    readOnlyPool: primaryRoPool,
  });
  const aipCfgRes = resolveAipConfigFromEnv(process.env);
  if (!aipCfgRes.ok) {
    console.error(`Startup aborted (fail-closed): ${aipCfgRes.error.code}: ${aipCfgRes.error.message}`);
    process.exit(1);
  }
  const s3CfgRes = resolveS3ConfigFromEnv(process.env);
  if (!s3CfgRes.ok) {
    console.error(`Startup aborted (fail-closed): ${s3CfgRes.error.code}: ${s3CfgRes.error.message}`);
    process.exit(1);
  }
  const oidcCfgRes = resolveOidcConfigFromEnv(process.env);
  if (!oidcCfgRes.ok) {
    console.error(`Startup aborted (fail-closed): ${oidcCfgRes.error.code}: ${oidcCfgRes.error.message}`);
    process.exit(1);
  }
  const lakehouseDirRes = resolveLakehouseDirFromEnv(process.env);
  if (!lakehouseDirRes.ok) {
    console.error(`Startup aborted (fail-closed): ${lakehouseDirRes.error.code}: ${lakehouseDirRes.error.message}`);
    process.exit(1);
  }
  const lakehouse = lakehouseDirRes.value
    ? new DuckDbLakehouse({ rootDir: lakehouseDirRes.value })
    : undefined;
  const oidcVerifier = oidcCfgRes.value ? new OidcJwtVerifier(oidcCfgRes.value) : undefined;
  const s3Config = s3CfgRes.value;
  const aip = aipCfgRes.value
    ? new VisraAipEngine({
        providerClient: createHttpAipClient(aipCfgRes.value),
        ledger,
        approvals,
        graph,
        pipelines,
        objectTypes: bundle.objectTypes,
        actionTypes: bundle.actionTypes,
        policies: bundle.policies,
        writePool: txWritePool,
        readOnlyPool,
      })
    : undefined;
  const connectorAllowedOrigins = (process.env['VISRA_CONNECTOR_ALLOWED_ORIGINS'] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const metricsToken = (process.env['VISRA_METRICS_TOKEN'] ?? '').trim() || undefined;
  const rawLogLevel = (process.env['VISRA_LOG_LEVEL'] ?? 'info').toLowerCase();
  const minLevel: LogLevel = rawLogLevel === 'warn' || rawLogLevel === 'error' ? rawLogLevel : 'info';
  const nodeId = (process.env['VISRA_NODE_ID'] ?? '').trim() || `visra-${os.hostname()}`;
  const logger = createStructuredLogger({ service: 'visra', nodeId, minLevel });
  const ctx: VisraServerContext = {
    ledger,
    staging,
    approvals,
    graph,
    pipelines,
    ...(lakehouse ? { lakehouse } : {}),
    views,
    cluster,
    jobQueue,
    readReplicaCount: replicaPools.length,
    metricsCounter: createHttpMetricsCounter(),
    logger,
    ...(metricsToken ? { metricsToken } : {}),
    ...(oidcVerifier ? { oidcVerifier } : {}),
    ...(s3Config ? { s3Config } : {}),
    ...(aip ? { aip } : {}),
    connectorAllowedOrigins,
    objectTypes: bundle.objectTypes,
    actionTypes: bundle.actionTypes,
    policies: bundle.policies,
    signingKey: env.signingKey,
    revocation: ledger.getRevocationStore(),
    pingHealth: async () => {
      try {
        await primaryRoPool.query('SELECT 1');
        return true;
      } catch {
        return false;
      }
    },
  };
  return { ctx, bundle, writePool, readOnlyPool: primaryRoPool };
}

function startMcpStdio(ctx: VisraServerContext): void {
  const rawToken = process.env['VISRA_MCP_TOKEN'];
  const tokenRes = verifySignedToken(rawToken, ctx.signingKey, new Date().toISOString());
  if (!tokenRes.ok) {
    console.error(`MCP startup aborted (fail-closed): ${tokenRes.error.message}`);
    process.exit(1);
  }
  const sessionToken = tokenRes.value;
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    let parsed: { id?: JsonValue; method?: string; params?: Record<string, unknown> };
    try {
      parsed = JSON.parse(line) as typeof parsed;
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n',
      );
      return;
    }
    if (parsed.method === 'initialize') {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: parsed.id ?? null,
          result: {
            protocolVersion: '2024-11-05',
            serverInfo: { name: 'visra', version: '1.1.0' },
            capabilities: { tools: {} },
          },
        }) + '\n',
      );
      return;
    }
    if (parsed.method === 'tools/list') {
      const searchTools = Array.from(ctx.objectTypes.values()).map((ot) => ({
        name: `search_${ot.typeName.toLowerCase()}`,
        description: `Bounded visibility-scoped search over ${ot.typeName} (max limit 100)`,
      }));
      const actionTools = Array.from(ctx.actionTypes.values()).map((at) => ({
        name: `action_${at.actionName}`,
        description: `Governed single-effect action ${at.actionName} (tier=${at.adapterTier})`,
      }));
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: parsed.id ?? null, result: { tools: [...searchTools, ...actionTools] } }) + '\n',
      );
      return;
    }
    if (parsed.method === 'tools/call') {
      const toolName = String(parsed.params?.['name'] ?? '');
      const toolArgs = (parsed.params?.['arguments'] as Record<string, unknown>) ?? {};
      if (await ctx.revocation.isRevoked(sessionToken.tokenId)) {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id ?? null,
            result: {
              isError: true,
              content: [{ type: 'text', text: JSON.stringify(err('TOKEN_REVOKED', 'MCP session token revoked')) }],
            },
          }) + '\n',
        );
        return;
      }
      if (toolName.startsWith('search_')) {
        const match = Array.from(ctx.objectTypes.values()).find(
          (ot) => `search_${ot.typeName.toLowerCase()}` === toolName,
        );
        if (!match) {
          process.stdout.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: parsed.id ?? null,
              result: {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify(err('TARGET_NOT_FOUND', `Unknown object search tool "${toolName}"`)) }],
              },
            }) + '\n',
          );
          return;
        }
        const searchReq: BoundedSearchRequest = {
          filters: Array.isArray(toolArgs['filters']) ? (toolArgs['filters'] as BoundedSearchRequest['filters']) : [],
          ...(typeof toolArgs['limit'] === 'number' ? { limit: toolArgs['limit'] } : {}),
          ...(typeof toolArgs['cursorPk'] === 'string' ? { cursorPk: toolArgs['cursorPk'] } : {}),
          includePendingLockHint: toolArgs['includePendingLockHint'] === true,
        };
        const policy = ctx.policies.getPolicy(match.typeName, sessionToken);
        const built = buildBoundedSelectSql(match, policy, sessionToken, searchReq);
        if (!built.ok) {
          process.stdout.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: parsed.id ?? null,
              result: { isError: true, content: [{ type: 'text', text: JSON.stringify(built) }] },
            }) + '\n',
          );
          return;
        }
        const rows = await ctx.ledger.runSafeReadQuery(built.value.sql, built.value.params);
        const hasMore = rows.length > built.value.appliedLimit;
        const items = hasMore ? rows.slice(0, built.value.appliedLimit) : rows;
        process.stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id ?? null,
            result: {
              isError: false,
              content: [{ type: 'text', text: JSON.stringify({ ok: true, value: { items, hasMore } }) }],
            },
          }) + '\n',
        );
        return;
      }
      if (toolName.startsWith('action_')) {
        const actionName = toolName.slice('action_'.length);
        const result = await ctx.ledger.execute({
          actionName,
          idempotencyKey: String(toolArgs['idempotencyKey'] ?? ''),
          params: (toolArgs['params'] as Record<string, unknown>) ?? {},
          token: sessionToken,
          envelope: {
            touchedUntrustedFreeText: true,
            touchedExternalDocs: true,
            isAgentCaller: true,
            taintSources: ['mcp_agent_session'],
          },
        });
        process.stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id ?? null,
            result: {
              isError: !result.ok,
              content: [{ type: 'text', text: JSON.stringify(result) }],
            },
          }) + '\n',
        );
        return;
      }
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: parsed.id ?? null,
          result: {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify(err('UNKNOWN_ACTION', `Unknown tool "${toolName}"`)) }],
          },
        }) + '\n',
      );
      return;
    }
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: parsed.id ?? null, error: { code: -32601, message: 'Method not found' } }) + '\n',
    );
  });
}

async function runCli(argv: readonly string[]): Promise<void> {
  const cmd = argv[0];
  if (cmd === 'export-ir') {
    const allowLossy = argv.includes('--allow-lossy');
    const contractFlag = argv.find((a) => a.startsWith('--contract='));
    const contractPath = contractFlag ? contractFlag.slice('--contract='.length) : process.env['VISRA_CONTRACT_MODULE'];
    let objectTypes: readonly ObjectTypeDef[] = [];
    let linkTypes: readonly LinkTypeDef[] = [];
    let actionTypes: readonly ActionTypeDef[] = [];
    if (contractPath) {
      const loaded = await loadDomainBundleFromPath(contractPath);
      if (!loaded.ok) {
        console.error(JSON.stringify(loaded.error, null, 2));
        process.exit(1);
      }
      objectTypes = Array.from(loaded.value.objectTypes.values());
      linkTypes = loaded.value.linkTypes;
      actionTypes = Array.from(loaded.value.actionTypes.values());
    }
    const result = exportContractIr({
      objectTypes,
      linkTypes,
      actionTypes,
      allowLossy,
    });
    if (!result.ok) {
      console.error(JSON.stringify(result.error, null, 2));
      process.exit(1);
    }
    // Persist --allow-lossy audit record when DATABASE_URL is configured.
    if (result.value.lossReport.requiresAllowLossy && process.env['DATABASE_URL']) {
      const { ctx, writePool, readOnlyPool } = await createRuntimeFromEnv();
      try {
        await ctx.ledger.recordExportAudit({
          exporterActor: process.env['USER'] ?? 'cli',
          gitSha: process.env['VISRA_GIT_SHA'] ?? 'unknown',
          structuralCount: result.value.lossReport.totalStructuralRules,
          opaqueCount: result.value.lossReport.totalOpaqueClosures,
          allowLossy,
          actionIds: result.value.lossReport.actions.map((a) => a.actionName),
        });
      } finally {
        await writePool.end();
        await readOnlyPool.end();
      }
    }
    console.log(JSON.stringify(result.value, null, 2));
    return;
  }
  if (cmd === 'migrate') {
    const env = requireEnv();
    const pool = new Pool({ connectionString: env.databaseUrl });
    try {
      const migDir = path.resolve(process.cwd(), 'migrations');
      const entries = (await fs.readdir(migDir)).filter((f) => f.endsWith('.sql')).sort();
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const file of entries) {
          const ddl = await fs.readFile(path.join(migDir, file), 'utf8');
          await client.query(ddl);
        }
        await client.query('COMMIT');
        console.log(`Applied migrations: ${entries.join(', ')}`);
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally {
        client.release();
      }
    } finally {
      await pool.end();
    }
    return;
  }
  if (cmd === 'revoke-token') {
    const tokenId = argv[1];
    const reason = argv.slice(2).join(' ') || 'operator_revoked';
    if (!tokenId) {
      console.error('Usage: visra --role=cli revoke-token <tokenId> <reason>');
      process.exit(2);
    }
    const { ctx, writePool, readOnlyPool } = await createRuntimeFromEnv();
    try {
      const revoker = new PgRevocationLookup(readOnlyPool, asTxPool(writePool));
      await revoker.revoke(tokenId, reason);
      console.log(`Revoked token "${tokenId}" (${reason})`);
      void ctx;
    } finally {
      await writePool.end();
      await readOnlyPool.end();
    }
    return;
  }
  if (cmd === 'reconcile-once') {
    const { ctx, writePool, readOnlyPool } = await createRuntimeFromEnv();
    try {
      const count = await ctx.ledger.reconcilePendingBatch(50);
      console.log(`Reconciled ${count} pending/reconciling action(s)`);
    } finally {
      await writePool.end();
      await readOnlyPool.end();
    }
    return;
  }
  if (cmd === 'mint-token') {
    const signingKey = process.env['VISRA_TOKEN_SIGNING_KEY'] ?? '';
    const keyCheck = assertStrongSigningKey(signingKey);
    if (!keyCheck.ok) {
      console.error(`Abort (fail-closed): ${keyCheck.error.message}`);
      process.exit(1);
    }
    const actorFlag = argv.find((a) => a.startsWith('--actor='))?.slice('--actor='.length);
    const rolesFlag = argv.find((a) => a.startsWith('--roles='))?.slice('--roles='.length);
    const ttlFlag = argv.find((a) => a.startsWith('--ttl-seconds='))?.slice('--ttl-seconds='.length) ?? '3600';
    const tokenId = argv.find((a) => a.startsWith('--token-id='))?.slice('--token-id='.length) ?? `tok_${randomUUID()}`;
    const chainFlag = argv.find((a) => a.startsWith('--caller-chain='))?.slice('--caller-chain='.length);

    if (!actorFlag || !rolesFlag) {
      console.error(
        'Usage: visra --role=cli mint-token --actor=<id> --roles=<r1,r2> [--ttl-seconds=3600] [--attr=k=v] [--caller-chain=a,b] [--token-id=id]',
      );
      process.exit(2);
    }
    const ttlSeconds = Number(ttlFlag);
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 604800) {
      console.error('ttl-seconds must be an integer between 1 and 604800 (7 days max)');
      process.exit(2);
    }
    const attributes: Record<string, string> = {};
    for (const a of argv) {
      if (a.startsWith('--attr=')) {
        const kv = a.slice('--attr='.length);
        const eq = kv.indexOf('=');
        if (eq > 0) {
          attributes[kv.slice(0, eq)] = kv.slice(eq + 1);
        }
      }
    }
    const tokenPayload: DelegatedToken = {
      tokenId,
      actorId: actorFlag,
      callerChain: chainFlag ? chainFlag.split(',').filter(Boolean) : [actorFlag],
      roles: rolesFlag.split(',').filter(Boolean),
      attributes,
      expiresAtIso: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
    };
    const signed = signDelegatedToken(tokenPayload, signingKey);
    if (!signed.ok) {
      console.error(JSON.stringify(signed.error, null, 2));
      process.exit(1);
    }
    console.log(
      JSON.stringify(
        {
          tokenId: tokenPayload.tokenId,
          actorId: tokenPayload.actorId,
          expiresAtIso: tokenPayload.expiresAtIso,
          token: signed.value,
        },
        null,
        2,
      ),
    );
    return;
  }
  if (cmd === 'init') {
    const targetDir = argv[1] ?? './visra-domain';
    const created = await scaffoldStarterBundle(targetDir);
    if (!created.ok) {
      console.error(`${created.error.code}: ${created.error.message}`);
      process.exit(1);
    }
    console.log(
      `Scaffolded starter domain workspace in ${created.value.targetDir}\n` +
        created.value.files.map((f) => `  - ${f}`).join('\n') +
        `\nNext: open ${path.join(created.value.targetDir, 'README.md')}`,
    );
    return;
  }
  console.log(
    'Usage: visra --role=cli <init [dir] | migrate | export-ir [--contract=<file>] [--allow-lossy] | mint-token --actor=<id> --roles=<r1,r2> | revoke-token <id> <reason> | reconcile-once>',
  );
}

function isDirectExecution(): boolean {
  const invoked = process.argv[1];
  if (!invoked) return false;
  return invoked.endsWith('/main.js') || invoked.endsWith('/main.ts');
}

if (isDirectExecution()) {
  const args = process.argv.slice(2);
  const role = parseRole(args);

  if (role === 'cli') {
    runCli(args.filter((a) => !a.startsWith('--role='))).catch((e) => {
      console.error(e);
      process.exit(1);
    });
  } else {
    createRuntimeFromEnv()
      .then(({ ctx, bundle }) => {
        const nodeId =
          (process.env['VISRA_NODE_ID'] ?? '').trim() ||
          `${role}-${os.hostname()}-${randomUUID().slice(0, 8)}`;
        const sendHeartbeat = () => {
          ctx.cluster
            ?.heartbeat({ nodeId, role, version: '1.1.0' })
            .catch((e) => console.error('heartbeat error:', e));
        };
        sendHeartbeat();
        setInterval(sendHeartbeat, 10_000).unref();

        if (role === 'server') {
          const port = Number(process.env['VISRA_PORT'] ?? '8080');
          const server = http.createServer(createVisraHttpHandler(ctx));
          server.listen(port, () => {
            console.log(
              `Visra server listening on :${port} (nodeId="${nodeId}", bundle="${bundle.name}", replicas=${ctx.readReplicaCount ?? 0})`,
            );
          });
        } else if (role === 'mcp') {
          startMcpStdio(ctx);
        } else if (role === 'worker') {
          const pollMs = Math.max(200, Number(process.env['VISRA_WORKER_POLL_MS'] ?? '1000'));
          const leaseSeconds = Math.max(5, Number(process.env['VISRA_WORKER_LEASE_SECONDS'] ?? '60'));
          console.log(`Visra worker running (nodeId="${nodeId}", poll=${pollMs}ms, lease=${leaseSeconds}s)`);
          let busy = false;
          setInterval(async () => {
            if (busy || !ctx.jobQueue) return;
            busy = true;
            try {
              await ctx.jobQueue.reclaimExpiredLeases();
              const job = await ctx.jobQueue.claimNext({ workerId: nodeId, leaseSeconds });
              if (!job) return;
              if (job.kind === 'reconcile_batch') {
                const count = await ctx.ledger.reconcilePendingBatch(50);
                await ctx.jobQueue.complete({
                  jobId: job.jobId,
                  workerId: nodeId,
                  leaseToken: job.leaseToken,
                  result: { reconciled: count },
                });
              } else if (job.kind === 'pipeline_run' && ctx.pipelines) {
                const pipelineId = typeof job.payload['pipelineId'] === 'string' ? job.payload['pipelineId'] : '';
                const attrs: Record<string, string> = {};
                for (const [k, v] of Object.entries(job.visibilityMarkings)) {
                  if (typeof v === 'string') attrs[k] = v;
                }
                const workerToken: DelegatedToken = {
                  tokenId: `tok_worker_${job.jobId}`,
                  actorId: job.createdBy,
                  callerChain: [job.createdBy, `worker:${nodeId}`],
                  roles: ['visra_operator'],
                  attributes: attrs,
                  expiresAtIso: new Date(Date.now() + leaseSeconds * 1000).toISOString(),
                };
                const runRes = await ctx.pipelines.runPipeline({ pipelineId, token: workerToken });
                if (runRes.ok) {
                  await ctx.jobQueue.complete({
                    jobId: job.jobId,
                    workerId: nodeId,
                    leaseToken: job.leaseToken,
                    result: { runId: runRes.value.runId, rowsWritten: runRes.value.rowsWritten },
                  });
                } else {
                  await ctx.jobQueue.fail({
                    jobId: job.jobId,
                    workerId: nodeId,
                    leaseToken: job.leaseToken,
                    errorMessage: `${runRes.error.code}: ${runRes.error.message}`,
                  });
                }
              }
            } catch (e) {
              console.error('worker tick error:', e);
            } finally {
              busy = false;
            }
          }, pollMs);
        } else {
          const intervalMs = Number(process.env['VISRA_RECONCILER_INTERVAL_MS'] ?? '5000');
          const leaseSeconds = Math.max(10, Number(process.env['VISRA_LEADER_LEASE_SECONDS'] ?? '30'));
          console.log(
            `Visra leader-elected reconciler running (nodeId="${nodeId}", interval=${intervalMs}ms, lease=${leaseSeconds}s)`,
          );
          setInterval(async () => {
            try {
              if (ctx.cluster) {
                const lease = await ctx.cluster.tryAcquireOrRenewLeader({
                  leaseName: 'reconciler',
                  holderId: nodeId,
                  leaseSeconds,
                });
                if (!lease) return;
              }
              await ctx.ledger.reconcilePendingBatch(25);
            } catch (e) {
              console.error('reconcile error:', e);
            }
          }, intervalMs);
        }
      })
      .catch((e) => {
        console.error(e);
        process.exit(1);
      });
  }
}
