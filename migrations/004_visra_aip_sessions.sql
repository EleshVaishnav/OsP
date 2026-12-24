-- Visra Stage 4: Audited AIP Investigation Runs (004_visra_aip_sessions.sql)
-- Stores natural-language prompts, tool-call traces, answers, and durable approval proposals.

CREATE TABLE IF NOT EXISTS visra_aip_runs (
    run_id              TEXT PRIMARY KEY,
    actor_id            TEXT NOT NULL,
    caller_chain        JSONB NOT NULL,
    provider            TEXT NOT NULL CHECK (provider IN ('gemini', 'openai', 'anthropic', 'ollama')),
    model               TEXT NOT NULL,
    prompt              TEXT NOT NULL,
    answer              TEXT NOT NULL,
    tool_trace_json     JSONB NOT NULL,
    proposals_json      JSONB NOT NULL,
    visibility_markings JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_aip_runs_actor
    ON visra_aip_runs (actor_id, created_at DESC);
