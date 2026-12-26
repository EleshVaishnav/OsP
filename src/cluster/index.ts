/**
 * Visra v0.7.0 (Layer 1 — Horizontal Scale Core) (src/cluster/index.ts).
 *
 * Provides multi-node primitives strictly on PostgreSQL 17 (zero Redis/Kafka/etcd required):
 *   1. PgClusterCoordinator: monotonic fencing-token leader leases + node heartbeat registry.
 *   2. PgJobQueue: distributed `FOR UPDATE SKIP LOCKED` queue with lease tokens, retries, backoff, and DLQ.
 *   3. ReadReplicaRouter: round-robin read-replica pool with automatic fallback to primary RO pool.
 *   4. Prometheus text exposition formatter (zero extra dependencies).
 */

import { randomUUID } from 'node:crypto';
import os from 'node:os';
import {
  assertStorableJson,
  err,
  ok,
  type JsonObject,
  type JsonValue,
  type Result,
} from '../contract/index.js';
import type { DelegatedToken } from '../policy/index.js';
import type { QueryResultLike, SqlClientLike } from '../ledger/pg-store.js';

export type ClusterNodeRole = 'server' | 'worker' | 'reconciler' | 'mcp';
export type VisraJobKind = 'pipeline_run' | 'reconcile_batch';
export type VisraJobStatus = 'QUEUED' | 'LEASED' | 'SUCCEEDED' | 'FAILED' | 'DEAD_LETTER';

export interface LeaderLeaseRecord {
  readonly leaseName: string;
  readonly holderId: string;
  readonly fencingToken: number;
  readonly expiresAtIso: string;
}

export interface ClusterNodeRecord {
  readonly nodeId: string;
  readonly role: ClusterNodeRole;
  readonly hostname: string;
  readonly version: string;
  readonly active: boolean;
  readonly lastHeartbeatAtIso: string;
  readonly startedAtIso: string;
}

export interface JobRecord {
  readonly jobId: string;
  readonly kind: VisraJobKind;
  readonly payload: JsonObject;
  readonly status: VisraJobStatus;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly workerId: string | null;
  readonly leaseToken: number;
  readonly leaseExpiresAtIso: string | null;
  readonly availableAtIso: string;
  readonly result: JsonObject | null;
  readonly lastError: string | null;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly createdBy: string;
  readonly createdAtIso: string;
  readonly updatedAtIso: string;
}

export interface ClusterStatusSnapshot {
  readonly activeNodes: number;
  readonly staleNodes: number;
  readonly nodes: readonly ClusterNodeRecord[];
  readonly leases: readonly LeaderLeaseRecord[];
  readonly jobCounts: Readonly<Record<VisraJobStatus, number>>;
  readonly fencedEntities: number;
}

interface JobDbRow {
  job_id: string;
  kind: VisraJobKind;
  payload_json: JsonObject;
  status: VisraJobStatus;
  attempts: number;
  max_attempts: number;
  worker_id: string | null;
  lease_token: string | number;
  lease_expires_at: string | Date | null;
  available_at: string | Date;
  result_json: JsonObject | null;
  last_error: string | null;
  visibility_markings: Readonly<Record<string, JsonValue>>;
  created_by: string;
  created_at: string | Date;
  updated_at: string | Date;
}

function iso(v: string | Date | null | undefined): string {
  if (!v) return '';
  return v instanceof Date ? v.toISOString() : String(v);
}

function mapJob(r: JobDbRow): JobRecord {
  return {
    jobId: r.job_id,
    kind: r.kind,
    payload: r.payload_json,
    status: r.status,
    attempts: Number(r.attempts),
    maxAttempts: Number(r.max_attempts),
    workerId: r.worker_id,
    leaseToken: Number(r.lease_token),
    leaseExpiresAtIso: r.lease_expires_at ? iso(r.lease_expires_at) : null,
    availableAtIso: iso(r.available_at),
    result: r.result_json,
    lastError: r.last_error,
    visibilityMarkings: r.visibility_markings,
    createdBy: r.created_by,
    createdAtIso: iso(r.created_at),
    updatedAtIso: iso(r.updated_at),
  };
}

function canSeeMarkings(
  token: DelegatedToken,
  markings: Readonly<Record<string, JsonValue>>,
): boolean {
  const entries = Object.entries(markings);
  if (entries.length === 0) {
    return token.roles.includes('admin') || token.roles.includes('visra_operator');
  }
  return entries.every(([k, v]) => token.attributes[k] !== undefined && token.attributes[k] === v);
}

/**
 * Round-robin read-replica router with fallback to primary read-only pool.
 * Strictly read-only: every pool passed here must use SELECT-only `visra_ro` credentials.
 */
export class ReadReplicaRouter implements SqlClientLike {
  private readonly primaryRo: SqlClientLike;
  private readonly replicas: readonly SqlClientLike[];
  private cursor = 0;

  constructor(primaryRo: SqlClientLike, replicas: readonly SqlClientLike[] = []) {
    this.primaryRo = primaryRo;
    this.replicas = replicas;
  }

  public getReplicaCount(): number {
    return this.replicas.length;
  }

  public async query<T = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<QueryResultLike<T>> {
    if (this.replicas.length === 0) {
      return this.primaryRo.query<T>(text, values);
    }
    const start = this.cursor % this.replicas.length;
    this.cursor = (this.cursor + 1) % this.replicas.length;
    const replica = this.replicas[start]!;
    try {
      return await replica.query<T>(text, values);
    } catch {
      // Fall back to primary read-only pool if a replica drops temporarily.
      return this.primaryRo.query<T>(text, values);
    }
  }
}

/**
 * Atomic leader election & heartbeat registry backed by PostgreSQL 17.
 */
export class PgClusterCoordinator {
  private readonly writePool: SqlClientLike;
  private readonly readOnlyPool: SqlClientLike;

  constructor(args: { readonly writePool: SqlClientLike; readonly readOnlyPool: SqlClientLike }) {
    this.writePool = args.writePool;
    this.readOnlyPool = args.readOnlyPool;
  }

  public async heartbeat(args: {
    readonly nodeId: string;
    readonly role: ClusterNodeRole;
    readonly version: string;
    readonly meta?: JsonObject;
  }): Promise<void> {
    const hostname = os.hostname();
    await this.writePool.query(
      `INSERT INTO "visra_cluster_nodes" ("node_id", "role", "hostname", "version", "meta_json", "last_heartbeat_at")
       VALUES ($1,$2,$3,$4,$5::jsonb,NOW())
       ON CONFLICT ("node_id") DO UPDATE
         SET "role" = EXCLUDED."role",
             "hostname" = EXCLUDED."hostname",
             "version" = EXCLUDED."version",
             "meta_json" = EXCLUDED."meta_json",
             "last_heartbeat_at" = NOW()`,
      [args.nodeId, args.role, hostname, args.version, JSON.stringify(args.meta ?? {})],
    );
  }

  /**
   * Attempts to acquire or renew a named leader lease.
   * Returns a monotonic `fencingToken` when leadership is held by `holderId`, else `undefined`.
   */
  public async tryAcquireOrRenewLeader(args: {
    readonly leaseName: string;
    readonly holderId: string;
    readonly leaseSeconds: number;
  }): Promise<LeaderLeaseRecord | undefined> {
    const safeSeconds = Math.max(5, Math.min(300, Math.floor(args.leaseSeconds)));
    const res = await this.writePool.query<{
      lease_name: string;
      holder_id: string;
      fencing_token: string | number;
      expires_at: string | Date;
    }>(
      `INSERT INTO "visra_leader_leases" ("lease_name", "holder_id", "fencing_token", "expires_at", "updated_at")
       VALUES ($1, $2, 1, NOW() + make_interval(secs => $3), NOW())
       ON CONFLICT ("lease_name") DO UPDATE
         SET "holder_id" = EXCLUDED."holder_id",
             "fencing_token" = CASE
               WHEN "visra_leader_leases"."holder_id" = EXCLUDED."holder_id"
                 THEN "visra_leader_leases"."fencing_token"
               ELSE "visra_leader_leases"."fencing_token" + 1
             END,
             "expires_at" = NOW() + make_interval(secs => $3),
             "updated_at" = NOW()
       WHERE "visra_leader_leases"."holder_id" = EXCLUDED."holder_id"
          OR "visra_leader_leases"."expires_at" <= NOW()
       RETURNING "lease_name", "holder_id", "fencing_token", "expires_at"`,
      [args.leaseName, args.holderId, safeSeconds],
    );
    const row = res.rows[0];
    if (!row) return undefined;
    return {
      leaseName: row.lease_name,
      holderId: row.holder_id,
      fencingToken: Number(row.fencing_token),
      expiresAtIso: iso(row.expires_at),
    };
  }

  /**
   * Releases a leader lease strictly matching both `holderId` and `fencingToken`.
   */
  public async releaseLeader(args: {
    readonly leaseName: string;
    readonly holderId: string;
    readonly fencingToken: number;
  }): Promise<boolean> {
    const res = await this.writePool.query(
      `DELETE FROM "visra_leader_leases"
       WHERE "lease_name" = $1 AND "holder_id" = $2 AND "fencing_token" = $3`,
      [args.leaseName, args.holderId, args.fencingToken],
    );
    return (res.rowCount ?? 0) > 0;
  }

  public async getStatusSnapshot(staleAfterSeconds = 45): Promise<ClusterStatusSnapshot> {
    const safeStale = Math.max(5, Math.min(3600, Math.floor(staleAfterSeconds)));
    const [nodesRes, leasesRes, jobsRes, fencesRes] = await Promise.all([
      this.readOnlyPool.query<{
        node_id: string;
        role: ClusterNodeRole;
        hostname: string;
        version: string;
        active: boolean;
        last_heartbeat_at: string | Date;
        started_at: string | Date;
      }>(
        `SELECT "node_id", "role", "hostname", "version",
                ("last_heartbeat_at" > NOW() - make_interval(secs => $1)) AS "active",
                "last_heartbeat_at", "started_at"
         FROM "visra_cluster_nodes"
         ORDER BY "last_heartbeat_at" DESC
         LIMIT 200`,
        [safeStale],
      ),
      this.readOnlyPool.query<{
        lease_name: string;
        holder_id: string;
        fencing_token: string | number;
        expires_at: string | Date;
      }>(
        `SELECT "lease_name", "holder_id", "fencing_token", "expires_at"
         FROM "visra_leader_leases"
         WHERE "expires_at" > NOW()
         ORDER BY "lease_name" ASC`,
      ),
      this.readOnlyPool.query<{ status: VisraJobStatus; c: string | number }>(
        `SELECT "status", COUNT(*) AS "c" FROM "visra_job_queue" GROUP BY "status"`,
      ),
      this.readOnlyPool.query<{ c: string | number }>(
        `SELECT COUNT(*) AS "c" FROM "visra_entity_fences"`,
      ),
    ]);

    const nodes: ClusterNodeRecord[] = nodesRes.rows.map((r) => ({
      nodeId: r.node_id,
      role: r.role,
      hostname: r.hostname,
      version: r.version,
      active: Boolean(r.active),
      lastHeartbeatAtIso: iso(r.last_heartbeat_at),
      startedAtIso: iso(r.started_at),
    }));
    const activeNodes = nodes.filter((n) => n.active).length;
    const jobCounts: Record<VisraJobStatus, number> = {
      QUEUED: 0,
      LEASED: 0,
      SUCCEEDED: 0,
      FAILED: 0,
      DEAD_LETTER: 0,
    };
    for (const r of jobsRes.rows) {
      jobCounts[r.status] = Number(r.c);
    }

    return {
      activeNodes,
      staleNodes: nodes.length - activeNodes,
      nodes,
      leases: leasesRes.rows.map((r) => ({
        leaseName: r.lease_name,
        holderId: r.holder_id,
        fencingToken: Number(r.fencing_token),
        expiresAtIso: iso(r.expires_at),
      })),
      jobCounts,
      fencedEntities: Number(fencesRes.rows[0]?.c ?? 0),
    };
  }
}

/**
 * Distributed Postgres job queue (`FOR UPDATE SKIP LOCKED`, monotonic lease tokens, backoff, DLQ).
 */
export class PgJobQueue {
  private readonly writePool: SqlClientLike;
  private readonly readOnlyPool: SqlClientLike;

  constructor(args: { readonly writePool: SqlClientLike; readonly readOnlyPool: SqlClientLike }) {
    this.writePool = args.writePool;
    this.readOnlyPool = args.readOnlyPool;
  }

  public async enqueue(args: {
    readonly kind: VisraJobKind;
    readonly payload: JsonObject;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
    readonly maxAttempts?: number;
  }): Promise<Result<JobRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    if (args.kind !== 'pipeline_run' && args.kind !== 'reconcile_batch') {
      return err('INVALID_PARAMS', `Unsupported job kind "${String(args.kind)}"`);
    }
    let cleanPayload: JsonObject;
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanPayload = assertStorableJson(args.payload) as JsonObject;
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    if (!canSeeMarkings(args.token, cleanMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for job markings');
    }
    const maxAttempts = Math.max(1, Math.min(10, Math.floor(args.maxAttempts ?? 3)));
    const jobId = `job_${randomUUID()}`;
    const res = await this.writePool.query<JobDbRow>(
      `INSERT INTO "visra_job_queue"
         ("job_id", "kind", "payload_json", "status", "max_attempts", "visibility_markings", "created_by")
       VALUES ($1,$2,$3::jsonb,'QUEUED',$4,$5::jsonb,$6)
       RETURNING *`,
      [
        jobId,
        args.kind,
        JSON.stringify(cleanPayload),
        maxAttempts,
        JSON.stringify(cleanMarkings),
        args.token.actorId,
      ],
    );
    const saved = res.rows[0];
    if (!saved) return err('INVALID_PARAMS', 'Failed to enqueue job');
    return ok(mapJob(saved));
  }

  /**
   * Claims the oldest eligible job atomically with `FOR UPDATE SKIP LOCKED`.
   * Zero duplicates across concurrent workers; increments monotonic `lease_token`.
   */
  public async claimNext(args: {
    readonly workerId: string;
    readonly leaseSeconds?: number;
  }): Promise<JobRecord | undefined> {
    const safeLease = Math.max(5, Math.min(600, Math.floor(args.leaseSeconds ?? 60)));
    const res = await this.writePool.query<JobDbRow>(
      `WITH next_job AS (
         SELECT "job_id"
         FROM "visra_job_queue"
         WHERE "status" = 'QUEUED'
           AND "available_at" <= NOW()
         ORDER BY "available_at" ASC, "created_at" ASC
         FOR UPDATE SKIP LOCKED
         LIMIT 1
       )
       UPDATE "visra_job_queue" j
       SET "status" = 'LEASED',
           "worker_id" = $1,
           "lease_token" = j."lease_token" + 1,
           "attempts" = j."attempts" + 1,
           "lease_expires_at" = NOW() + make_interval(secs => $2),
           "updated_at" = NOW()
       FROM next_job
       WHERE j."job_id" = next_job."job_id"
       RETURNING j.*`,
      [args.workerId, safeLease],
    );
    const row = res.rows[0];
    return row ? mapJob(row) : undefined;
  }

  public async complete(args: {
    readonly jobId: string;
    readonly workerId: string;
    readonly leaseToken: number;
    readonly result?: JsonObject;
  }): Promise<boolean> {
    const res = await this.writePool.query(
      `UPDATE "visra_job_queue"
       SET "status" = 'SUCCEEDED',
           "result_json" = $4::jsonb,
           "lease_expires_at" = NULL,
           "last_error" = NULL,
           "updated_at" = NOW()
       WHERE "job_id" = $1
         AND "worker_id" = $2
         AND "lease_token" = $3
         AND "status" = 'LEASED'`,
      [args.jobId, args.workerId, args.leaseToken, JSON.stringify(args.result ?? {})],
    );
    return (res.rowCount ?? 0) > 0;
  }

  public async fail(args: {
    readonly jobId: string;
    readonly workerId: string;
    readonly leaseToken: number;
    readonly errorMessage: string;
  }): Promise<'REQUEUED' | 'DEAD_LETTER' | 'STALE_LEASE'> {
    const res = await this.writePool.query<{ status: VisraJobStatus }>(
      `UPDATE "visra_job_queue"
       SET "status" = CASE WHEN "attempts" >= "max_attempts" THEN 'DEAD_LETTER' ELSE 'QUEUED' END,
           "available_at" = CASE
             WHEN "attempts" >= "max_attempts" THEN "available_at"
             ELSE NOW() + make_interval(secs => LEAST(300, POWER(2, "attempts")::int * 2))
           END,
           "lease_expires_at" = NULL,
           "worker_id" = NULL,
           "last_error" = $4,
           "updated_at" = NOW()
       WHERE "job_id" = $1
         AND "worker_id" = $2
         AND "lease_token" = $3
         AND "status" = 'LEASED'
       RETURNING "status"`,
      [args.jobId, args.workerId, args.leaseToken, args.errorMessage.slice(0, 1000)],
    );
    const updated = res.rows[0];
    if (!updated) return 'STALE_LEASE';
    return updated.status === 'DEAD_LETTER' ? 'DEAD_LETTER' : 'REQUEUED';
  }

  /**
   * Reclaims crashed-worker jobs whose lease expired (re-queues or dead-letters if exhausted).
   */
  public async reclaimExpiredLeases(): Promise<number> {
    const res = await this.writePool.query(
      `UPDATE "visra_job_queue"
       SET "status" = CASE WHEN "attempts" >= "max_attempts" THEN 'DEAD_LETTER' ELSE 'QUEUED' END,
           "worker_id" = NULL,
           "lease_expires_at" = NULL,
           "available_at" = NOW(),
           "last_error" = COALESCE("last_error", 'worker lease expired'),
           "updated_at" = NOW()
       WHERE "status" = 'LEASED'
         AND "lease_expires_at" <= NOW()`,
    );
    return res.rowCount ?? 0;
  }

  public async listVisibleJobs(
    token: DelegatedToken | undefined,
    limit = 50,
  ): Promise<readonly JobRecord[]> {
    if (!token) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = await this.readOnlyPool.query<JobDbRow>(
      `SELECT * FROM "visra_job_queue" ORDER BY "created_at" DESC LIMIT $1`,
      [safeLimit * 2],
    );
    return res.rows
      .filter((r) => canSeeMarkings(token, r.visibility_markings))
      .slice(0, safeLimit)
      .map(mapJob);
  }
}

export interface HttpMetricsCounter {
  record(status: number): void;
  getCounts(): Readonly<Record<string, number>>;
}

export function createHttpMetricsCounter(): HttpMetricsCounter {
  const counts: Record<string, number> = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
  return {
    record(status: number) {
      if (status >= 200 && status < 300) counts['2xx'] = (counts['2xx'] ?? 0) + 1;
      else if (status >= 300 && status < 400) counts['3xx'] = (counts['3xx'] ?? 0) + 1;
      else if (status >= 400 && status < 500) counts['4xx'] = (counts['4xx'] ?? 0) + 1;
      else if (status >= 500) counts['5xx'] = (counts['5xx'] ?? 0) + 1;
    },
    getCounts() {
      return { ...counts };
    },
  };
}

/**
 * Formats cluster, queue, fence, and HTTP request counters in Prometheus 0.0.4 text format.
 */
export function formatPrometheusMetrics(args: {
  readonly uptimeSeconds: number;
  readonly httpCounts: Readonly<Record<string, number>>;
  readonly snapshot: ClusterStatusSnapshot;
  readonly replicaCount: number;
}): string {
  const lines: string[] = [
    '# HELP visra_process_uptime_seconds Process uptime in seconds.',
    '# TYPE visra_process_uptime_seconds gauge',
    `visra_process_uptime_seconds ${Math.max(0, Math.floor(args.uptimeSeconds))}`,
    '# HELP visra_read_replicas_configured Configured read-replica PostgreSQL pools.',
    '# TYPE visra_read_replicas_configured gauge',
    `visra_read_replicas_configured ${args.replicaCount}`,
    '# HELP visra_cluster_nodes_active Active cluster nodes within heartbeat window.',
    '# TYPE visra_cluster_nodes_active gauge',
    `visra_cluster_nodes_active ${args.snapshot.activeNodes}`,
    '# HELP visra_cluster_nodes_stale Stale cluster nodes past heartbeat window.',
    '# TYPE visra_cluster_nodes_stale gauge',
    `visra_cluster_nodes_stale ${args.snapshot.staleNodes}`,
    '# HELP visra_fenced_entities_total Entities currently held under write fence.',
    '# TYPE visra_fenced_entities_total gauge',
    `visra_fenced_entities_total ${args.snapshot.fencedEntities}`,
    '# HELP visra_http_requests_total HTTP responses by status class.',
    '# TYPE visra_http_requests_total counter',
  ];
  for (const [cls, count] of Object.entries(args.httpCounts)) {
    lines.push(`visra_http_requests_total{status_class="${cls}"} ${count}`);
  }
  lines.push(
    '# HELP visra_jobs_by_status Jobs currently in visra_job_queue by status.',
    '# TYPE visra_jobs_by_status gauge',
  );
  for (const [st, count] of Object.entries(args.snapshot.jobCounts)) {
    lines.push(`visra_jobs_by_status{status="${st}"} ${count}`);
  }
  lines.push(
    '# HELP visra_leader_lease_active Active named leader leases.',
    '# TYPE visra_leader_lease_active gauge',
  );
  for (const lease of args.snapshot.leases) {
    const safeName = lease.leaseName.replace(/[^a-zA-Z0-9_:-]/g, '_');
    lines.push(`visra_leader_lease_active{lease_name="${safeName}"} 1`);
  }
  return lines.join('\n') + '\n';
}
