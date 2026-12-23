-- Visra core Postgres schema (Apache-2.0)
-- Enforces journal-first durability (I1), entity write fences (I3/I4),
-- Zone 1 staging isolation (I7), and append-only audit trail.

CREATE TABLE IF NOT EXISTS visra_action_journal (
    action_id           TEXT PRIMARY KEY,
    action_type         TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL UNIQUE,
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    state               TEXT NOT NULL CHECK (state IN (
                            'PENDING',
                            'RETRYING',
                            'RECONCILING',
                            'APPLIED',
                            'ROLLED_BACK',
                            'ABORTED_EXPIRED',
                            'UNKNOWN_OUTCOME',
                            'DRIFT_CONFLICT',
                            'REJECTED'
                        )),
    adapter_tier        TEXT NOT NULL CHECK (adapter_tier IN (
                            'local_only',
                            'idempotent',
                            'reconcilable_read_after_write',
                            'human_gated_non_idempotent'
                        )),
    correlation_id      TEXT,
    actor_id            TEXT NOT NULL,
    caller_chain        JSONB NOT NULL,
    token_expires_at    TIMESTAMPTZ NOT NULL,
    dispatched_at       TIMESTAMPTZ,
    retry_count         INTEGER NOT NULL DEFAULT 0,
    max_retries         INTEGER NOT NULL DEFAULT 3,
    taint_status        TEXT NOT NULL CHECK (taint_status IN ('clean', 'tainted_human_approved', 'tainted_deterministic_override')),
    plan_hash           TEXT NOT NULL,
    local_delta         JSONB NOT NULL,
    ext_op              JSONB,
    visibility_markings JSONB NOT NULL,
    last_error_code     TEXT,
    last_error_detail   TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_journal_state
    ON visra_action_journal (state, updated_at);

CREATE INDEX IF NOT EXISTS idx_visra_journal_entity
    ON visra_action_journal (entity_type, entity_id);

-- Active per-entity write fence. Released ONLY on terminal resolution.
CREATE TABLE IF NOT EXISTS visra_entity_fences (
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    action_id           TEXT NOT NULL REFERENCES visra_action_journal(action_id),
    lock_state          TEXT NOT NULL,
    acquired_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (entity_type, entity_id)
);

-- Namespaced ontology-owned overlay (never overwritten by source re-indexing).
CREATE TABLE IF NOT EXISTS visra_ontology_overlay (
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    property_name       TEXT NOT NULL,
    value_json          JSONB NOT NULL,
    updated_by          TEXT NOT NULL,
    updated_by_action   TEXT NOT NULL REFERENCES visra_action_journal(action_id),
    version             INTEGER NOT NULL DEFAULT 1,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (entity_type, entity_id, property_name)
);

-- Append-only immutable audit log (visibility-scoped on reads via visibility_markings).
CREATE TABLE IF NOT EXISTS visra_audit_log (
    audit_id            TEXT PRIMARY KEY,
    action_id           TEXT,
    event_type          TEXT NOT NULL,
    action_type         TEXT NOT NULL,
    entity_type         TEXT,
    entity_id           TEXT,
    actor_id            TEXT NOT NULL,
    caller_chain        JSONB NOT NULL,
    outcome_state       TEXT NOT NULL,
    error_code          TEXT,
    detail_json         JSONB NOT NULL,
    visibility_markings JSONB NOT NULL,
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_audit_entity
    ON visra_audit_log (entity_type, entity_id, recorded_at DESC);

-- Zone 1 staging buffer: opaque immutable ID + mutable candidate_type + provenance quotes.
-- Zero foreign keys and zero executable actions bound (I7).
CREATE TABLE IF NOT EXISTS visra_staging_candidates (
    staging_id          TEXT PRIMARY KEY,
    candidate_type      TEXT NOT NULL,
    payload_json        JSONB NOT NULL,
    provenance_quote    TEXT NOT NULL CHECK (length(trim(provenance_quote)) > 0),
    source_uri          TEXT NOT NULL,
    visibility_markings JSONB NOT NULL,
    promoted_entity_pk  TEXT,
    promoted_at         TIMESTAMPTZ,
    promoted_by         TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Revoked delegated token IDs (re-checked pre-dispatch and pre-retry per I5).
CREATE TABLE IF NOT EXISTS visra_revoked_tokens (
    token_id            TEXT PRIMARY KEY,
    revoked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason              TEXT NOT NULL
);

-- Audit trail for explicit --allow-lossy IR exports (ADR-0003 / I8).
CREATE TABLE IF NOT EXISTS visra_export_audits (
    export_id           TEXT PRIMARY KEY,
    exporter_actor      TEXT NOT NULL,
    git_sha             TEXT NOT NULL,
    structural_count    INTEGER NOT NULL,
    opaque_count        INTEGER NOT NULL,
    allow_lossy         BOOLEAN NOT NULL,
    action_ids          JSONB NOT NULL,
    exported_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
