-- Visra durable human-approval workflow (002_visra_approvals.sql)
-- Stores taint-blocked or high-impact action proposals bound to exact plan_hash (I6 / T6 / T7).

CREATE TABLE IF NOT EXISTS visra_approval_requests (
    approval_id         TEXT PRIMARY KEY,
    action_name         TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL,
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    params_json         JSONB NOT NULL,
    plan_hash           TEXT NOT NULL,
    proposed_diff_json  JSONB NOT NULL,
    taint_reasons_json  JSONB NOT NULL,
    requested_by        TEXT NOT NULL,
    caller_chain        JSONB NOT NULL,
    visibility_markings JSONB NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
    decided_by          TEXT,
    decision_note       TEXT,
    decided_at          TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_approvals_status_exp
    ON visra_approval_requests (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_visra_approvals_entity
    ON visra_approval_requests (entity_type, entity_id);
