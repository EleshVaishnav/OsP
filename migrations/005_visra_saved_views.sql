-- Visra v0.6.0: Persistent Saved Views (lightweight Contour / Workshop presets)

CREATE TABLE IF NOT EXISTS visra_saved_views (
    view_id             TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('explorer', 'analytics')),
    config_json         JSONB NOT NULL,
    visibility_markings JSONB NOT NULL,
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_visra_saved_views_kind
    ON visra_saved_views (kind, created_at DESC);
