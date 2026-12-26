-- Visra v0.7.0 (Layer 1 — Horizontal Scale Core):
-- Distributed leader leases (monotonic fencing tokens), cluster node heartbeats,
-- and FOR UPDATE SKIP LOCKED job queue with lease fencing & dead-letter handling.

CREATE TABLE IF NOT EXISTS visra_leader_leases (
    lease_name          TEXT PRIMARY KEY,
    holder_id           TEXT NOT NULL,
    fencing_token       BIGINT NOT NULL DEFAULT 1,
    expires_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS visra_cluster_nodes (
    node_id             TEXT PRIMARY KEY,
    role                TEXT NOT NULL CHECK (role IN ('server', 'worker', 'reconciler', 'mcp')),
    hostname            TEXT NOT NULL,
    version             TEXT NOT NULL,
    meta_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_heartbeat_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_cluster_nodes_hb
    ON visra_cluster_nodes (last_heartbeat_at DESC);

CREATE TABLE IF NOT EXISTS visra_job_queue (
    job_id              TEXT PRIMARY KEY,
    kind                TEXT NOT NULL CHECK (kind IN ('pipeline_run', 'reconcile_batch')),
    payload_json        JSONB NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('QUEUED', 'LEASED', 'SUCCEEDED', 'FAILED', 'DEAD_LETTER')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    max_attempts        INTEGER NOT NULL DEFAULT 3,
    worker_id           TEXT,
    lease_token         BIGINT NOT NULL DEFAULT 0,
    lease_expires_at    TIMESTAMPTZ,
    available_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    result_json         JSONB,
    last_error          TEXT,
    visibility_markings JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_job_queue_claim
    ON visra_job_queue (status, available_at, created_at);

CREATE INDEX IF NOT EXISTS idx_visra_job_queue_lease_exp
    ON visra_job_queue (status, lease_expires_at)
    WHERE status = 'LEASED';
