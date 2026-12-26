import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken } from '../src/policy/token.js';
import { asTxPool, PgLedgerStore, type SqlClientLike } from '../src/ledger/pg-store.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgPipelineEngine } from '../src/pipelines/index.js';
import {
  createHttpMetricsCounter,
  PgClusterCoordinator,
  PgJobQueue,
  ReadReplicaRouter,
} from '../src/cluster/index.js';
import { createVisraHttpHandler } from '../src/main.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'layer1-cluster-signing-key-32-chars-minimum!!';
const METRICS_SECRET = 'prom-scrape-secret-layer1-32chars-ok!';

const EU_OP: DelegatedToken = {
  tokenId: 'tok_c1_eu_op',
  actorId: 'human:eu-op',
  callerChain: ['human:eu-op'],
  roles: ['ops', 'visra_operator'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const US_USER: DelegatedToken = {
  tokenId: 'tok_c1_us',
  actorId: 'human:us-user',
  callerChain: ['human:us-user'],
  roles: ['ops'],
  attributes: { region: 'US', classification: 'PUBLIC' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'visra_c1_orders',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const NOOP_ACTION: ActionTypeDef = {
  actionName: 'touchOrder',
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

const sharedPolicies = {
  getPolicy: () => ({
    kind: 'and' as const,
    clauses: [
      { kind: 'eq_attr' as const, column: 'region', principalAttr: 'region' },
      { kind: 'eq_attr' as const, column: 'classification', principalAttr: 'classification' },
    ],
  }),
};

test('ReadReplicaRouter round-robins reads and falls back to primary RO pool on replica error', async () => {
  const hits: string[] = [];
  const primary: SqlClientLike = {
    query: async () => {
      hits.push('primary');
      return { rows: [], rowCount: 0 };
    },
  };
  const r1: SqlClientLike = {
    query: async () => {
      hits.push('r1');
      return { rows: [], rowCount: 0 };
    },
  };
  const r2: SqlClientLike = {
    query: async () => {
      hits.push('r2');
      throw new Error('replica connection lost');
    },
  };
  const router = new ReadReplicaRouter(primary, [r1, r2]);
  assert.equal(router.getReplicaCount(), 2);
  await router.query('SELECT 1');
  await router.query('SELECT 1');
  await router.query('SELECT 1');
  assert.deepEqual(hits, ['r1', 'r2', 'primary', 'r1']);
});

test(
  'Live PostgreSQL 17 Layer 1 Cluster: 4-way leader race, 8-worker SKIP LOCKED queue, DLQ, lease reclaim, probes, /metrics, job visibility',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);
    let server: http.Server | undefined;

    try {
      await writePool.query('DROP TABLE IF EXISTS "visra_c1_orders", "ds_c1_eu_csv", "ds_c1_eu_out"');
      await writePool.query(
        'TRUNCATE "visra_job_queue", "visra_cluster_nodes", "visra_leader_leases", "visra_lineage_edges", "visra_pipeline_runs", "visra_pipelines", "visra_datasets", "visra_data_sources", "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_revoked_tokens"',
      );
      await writePool.query(`
        CREATE TABLE "visra_c1_orders" (
          "order_id" TEXT PRIMARY KEY,
          "region" TEXT NOT NULL,
          "classification" TEXT NOT NULL
        );
      `);
      await writePool.query('GRANT SELECT ON "visra_c1_orders" TO visra_ro');

      const cluster = new PgClusterCoordinator({ writePool: txWrite, readOnlyPool: roPool });
      const jobQueue = new PgJobQueue({ writePool: txWrite, readOnlyPool: roPool });
      const pipelines = new PgPipelineEngine({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const ledger = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['touchOrder', NOOP_ACTION]]),
        adapters: new Map(),
        policies: sharedPolicies,
        sourceReader: {
          getRow: async (_t: string, id: string): Promise<Readonly<Record<string, JsonValue>> | undefined> => {
            const r = await roPool.query('SELECT * FROM "visra_c1_orders" WHERE "order_id" = $1', [id]);
            return r.rows[0] as Readonly<Record<string, JsonValue>> | undefined;
          },
        },
      });
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });

      // 1. 4-way parallel leader election race (monotonic fencing token).
      const contenders = ['rec-a', 'rec-b', 'rec-c', 'rec-d'];
      const race = await Promise.all(
        contenders.map((holderId) =>
          cluster.tryAcquireOrRenewLeader({ leaseName: 'reconciler', holderId, leaseSeconds: 30 }),
        ),
      );
      const winners = race.filter((r): r is NonNullable<typeof r> => r !== undefined);
      assert.equal(winners.length, 1, 'Exactly one reconciler may hold leadership');
      const leader1 = winners[0]!;
      assert.equal(leader1.fencingToken, 1);

      // Same holder renews cleanly without bumping fencing token.
      const renewed = await cluster.tryAcquireOrRenewLeader({
        leaseName: 'reconciler',
        holderId: leader1.holderId,
        leaseSeconds: 30,
      });
      assert.equal(renewed?.fencingToken, 1);

      // Wrong holder cannot release active lease.
      const wrongHolder = contenders.find((h) => h !== leader1.holderId)!;
      assert.equal(
        await cluster.releaseLeader({
          leaseName: 'reconciler',
          holderId: wrongHolder,
          fencingToken: leader1.fencingToken,
        }),
        false,
      );

      // Simulate lease expiry -> takeover strictly increments fencingToken to 2.
      await writePool.query(
        `UPDATE "visra_leader_leases" SET "expires_at" = NOW() - interval '2 seconds' WHERE "lease_name" = 'reconciler'`,
      );
      const leader2 = await cluster.tryAcquireOrRenewLeader({
        leaseName: 'reconciler',
        holderId: wrongHolder,
        leaseSeconds: 30,
      });
      assert.ok(leader2);
      assert.equal(leader2.holderId, wrongHolder);
      assert.equal(leader2.fencingToken, 2);

      // Stale leader1 cannot release leader2's lease!
      assert.equal(
        await cluster.releaseLeader({
          leaseName: 'reconciler',
          holderId: leader1.holderId,
          fencingToken: leader1.fencingToken,
        }),
        false,
      );

      // Heartbeat + status snapshot.
      await cluster.heartbeat({ nodeId: 'api-1', role: 'server', version: '0.7.0' });
      await cluster.heartbeat({ nodeId: 'worker-1', role: 'worker', version: '0.7.0' });
      const snap = await cluster.getStatusSnapshot();
      assert.equal(snap.activeNodes, 2);
      assert.equal(snap.leases.length, 1);

      // 2. 8 parallel workers draining 20 queued jobs with ZERO duplicate claims!
      const euMark = { region: 'EU', classification: 'RESTRICTED' };
      const enqueuedIds: string[] = [];
      for (let i = 0; i < 20; i += 1) {
        const res = await jobQueue.enqueue({
          kind: 'reconcile_batch',
          payload: { batchIndex: i },
          visibilityMarkings: euMark,
          token: EU_OP,
          maxAttempts: 2,
        });
        assert.equal(res.ok, true);
        if (res.ok) enqueuedIds.push(res.value.jobId);
      }

      const claimedByWorker = new Map<string, string>();
      const workers = Array.from({ length: 8 }, (_, wIdx) =>
        (async () => {
          const workerId = `worker-${wIdx}`;
          while (true) {
            const job = await jobQueue.claimNext({ workerId, leaseSeconds: 30 });
            if (!job) break;
            assert.equal(claimedByWorker.has(job.jobId), false, `Duplicate claim detected on ${job.jobId}!`);
            claimedByWorker.set(job.jobId, workerId);
            const done = await jobQueue.complete({
              jobId: job.jobId,
              workerId,
              leaseToken: job.leaseToken,
              result: { handledBy: workerId },
            });
            assert.equal(done, true);
          }
        })(),
      );
      await Promise.all(workers);
      assert.equal(claimedByWorker.size, 20, 'All 20 jobs must be processed exactly once');

      // 3. Lease expiration reclaim + stale-worker fence + DEAD_LETTER after maxAttempts.
      const retryJob = await jobQueue.enqueue({
        kind: 'reconcile_batch',
        payload: { flaky: true },
        visibilityMarkings: euMark,
        token: EU_OP,
        maxAttempts: 2,
      });
      assert.equal(retryJob.ok, true);
      if (!retryJob.ok) return;

      const c1 = await jobQueue.claimNext({ workerId: 'zombie-1', leaseSeconds: 10 });
      assert.equal(c1?.jobId, retryJob.value.jobId);
      assert.equal(c1?.leaseToken, 1);

      // Force lease expiration & reclaim -> re-queued.
      await writePool.query(
        `UPDATE "visra_job_queue" SET "lease_expires_at" = NOW() - interval '2 seconds' WHERE "job_id" = $1`,
        [retryJob.value.jobId],
      );
      assert.equal(await jobQueue.reclaimExpiredLeases(), 1);

      const c2 = await jobQueue.claimNext({ workerId: 'healthy-2', leaseSeconds: 30 });
      assert.equal(c2?.leaseToken, 2);

      // Zombie worker with stale leaseToken=1 CANNOT complete or fail healthy-2's job!
      assert.equal(
        await jobQueue.complete({ jobId: retryJob.value.jobId, workerId: 'zombie-1', leaseToken: 1 }),
        false,
      );
      assert.equal(
        await jobQueue.fail({
          jobId: retryJob.value.jobId,
          workerId: 'zombie-1',
          leaseToken: 1,
          errorMessage: 'stale write',
        }),
        'STALE_LEASE',
      );

      // Failing attempt 2 of maxAttempts=2 sends it straight to DEAD_LETTER.
      assert.equal(
        await jobQueue.fail({
          jobId: retryJob.value.jobId,
          workerId: 'healthy-2',
          leaseToken: 2,
          errorMessage: 'permanent failure',
        }),
        'DEAD_LETTER',
      );

      // 4. Live HTTP probes, fail-closed /metrics, cluster status RBAC, and hidden pipeline enqueue masking.
      const csv = await pipelines.ingestCsv({
        datasetName: 'c1_eu_csv',
        csvText: 'id,v\n1,a\n',
        visibilityMarkings: euMark,
        token: EU_OP,
      });
      assert.equal(csv.ok, true);
      const pip = await pipelines.createPipeline({
        name: 'c1_eu_pip',
        inputDatasets: ['c1_eu_csv'],
        outputDatasetName: 'c1_eu_out',
        selectSql: 'SELECT id, v FROM ds_c1_eu_csv',
        visibilityMarkings: euMark,
        token: EU_OP,
      });
      assert.equal(pip.ok, true);
      if (!pip.ok) return;

      server = http.createServer(
        createVisraHttpHandler({
          ledger,
          staging,
          pipelines,
          cluster,
          jobQueue,
          metricsToken: METRICS_SECRET,
          metricsCounter: createHttpMetricsCounter(),
          readReplicaCount: 2,
          objectTypes: new Map([['Order', ORDER_DEF]]),
          actionTypes: new Map([['touchOrder', NOOP_ACTION]]),
          policies: sharedPolicies,
          signingKey: SIGNING_KEY,
          revocation: ledger.getRevocationStore(),
          pingHealth: async () => true,
        }),
      );
      await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const euTok = signDelegatedToken(EU_OP, SIGNING_KEY);
      const usTok = signDelegatedToken(US_USER, SIGNING_KEY);
      assert.ok(euTok.ok && usTok.ok);
      const euHdr = { authorization: `Bearer ${euTok.value}`, 'content-type': 'application/json' };
      const usHdr = { authorization: `Bearer ${usTok.value}`, 'content-type': 'application/json' };

      // K8s probes unauthenticated.
      assert.equal((await fetch(`${base}/healthz`)).status, 200);
      assert.equal((await fetch(`${base}/readyz`)).status, 200);

      // /metrics fail-closed without token, accepts METRICS_SECRET and visra_operator token.
      assert.equal((await fetch(`${base}/metrics`)).status, 401);
      assert.equal((await fetch(`${base}/metrics`, { headers: usHdr })).status, 401);
      const promRes = await fetch(`${base}/metrics`, {
        headers: { authorization: `Bearer ${METRICS_SECRET}` },
      });
      assert.equal(promRes.status, 200);
      const promText = await promRes.text();
      assert.match(promText, /visra_cluster_nodes_active 2/);
      assert.match(promText, /visra_read_replicas_configured 2/);
      assert.match(promText, /visra_jobs_by_status\{status="DEAD_LETTER"\} 1/);
      assert.match(promText, /visra_jobs_by_status\{status="SUCCEEDED"\} 20/);

      // Cluster status RBAC.
      assert.equal((await fetch(`${base}/api/v1/cluster/status`, { headers: usHdr })).status, 403);
      assert.equal((await fetch(`${base}/api/v1/cluster/status`, { headers: euHdr })).status, 200);

      // US caller cannot enqueue hidden EU pipeline (masked 404).
      assert.equal(
        (await fetch(`${base}/api/v1/pipelines/${pip.value.pipelineId}/enqueue`, { method: 'POST', headers: usHdr })).status,
        404,
      );
      const enqOk = await fetch(`${base}/api/v1/pipelines/${pip.value.pipelineId}/enqueue`, {
        method: 'POST',
        headers: euHdr,
      });
      assert.equal(enqOk.status, 202);

      // US caller cannot see EU jobs.
      const usJobs = (await (await fetch(`${base}/api/v1/jobs`, { headers: usHdr })).json()) as { value: unknown[] };
      const euJobs = (await (await fetch(`${base}/api/v1/jobs`, { headers: euHdr })).json()) as { value: unknown[] };
      assert.equal(usJobs.value.length, 0);
      assert.ok(euJobs.value.length >= 22);
    } finally {
      if (server) await new Promise<void>((r) => server!.close(() => r()));
      await writePool.end();
      await roPool.end();
    }
  },
);
