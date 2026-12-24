-- Visra Stage 2: Real Data, Ontology Link Graph, Safe SQL Pipelines & Lineage (003_visra_ontology_data.sql)

CREATE TABLE IF NOT EXISTS visra_data_sources (
    source_id           TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('csv', 'rest_json', 'postgres')),
    config_json         JSONB NOT NULL,
    visibility_markings JSONB NOT NULL,
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS visra_datasets (
    dataset_id          TEXT PRIMARY KEY,
    source_id           TEXT REFERENCES visra_data_sources(source_id),
    name                TEXT NOT NULL UNIQUE,
    backing_table       TEXT NOT NULL UNIQUE,
    schema_json         JSONB NOT NULL,
    row_count           INTEGER NOT NULL DEFAULT 0,
    version             INTEGER NOT NULL DEFAULT 1,
    visibility_markings JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Real typed Ontology Link instances (supports forward, reverse, delete, and bounded BFS traversal).
CREATE TABLE IF NOT EXISTS visra_links (
    link_name           TEXT NOT NULL,
    from_type           TEXT NOT NULL,
    from_id             TEXT NOT NULL,
    to_type             TEXT NOT NULL,
    to_id               TEXT NOT NULL,
    visibility_markings JSONB NOT NULL,
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (link_name, from_type, from_id, to_type, to_id)
);

CREATE INDEX IF NOT EXISTS idx_visra_links_from
    ON visra_links (from_type, from_id, link_name);

CREATE INDEX IF NOT EXISTS idx_visra_links_to
    ON visra_links (to_type, to_id, link_name);

-- Safe declarative SQL pipelines (zero exec / eval).
CREATE TABLE IF NOT EXISTS visra_pipelines (
    pipeline_id         TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    input_datasets      JSONB NOT NULL,
    output_dataset_name TEXT NOT NULL,
    output_table        TEXT NOT NULL UNIQUE,
    select_sql          TEXT NOT NULL,
    visibility_markings JSONB NOT NULL,
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS visra_pipeline_runs (
    run_id              TEXT PRIMARY KEY,
    pipeline_id         TEXT NOT NULL REFERENCES visra_pipelines(pipeline_id),
    status              TEXT NOT NULL CHECK (status IN ('RUNNING', 'SUCCEEDED', 'FAILED')),
    rows_written        INTEGER NOT NULL DEFAULT 0,
    error_message       TEXT,
    triggered_by        TEXT NOT NULL,
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at         TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_visra_pipeline_runs_pid
    ON visra_pipeline_runs (pipeline_id, started_at DESC);

-- Real upstream -> downstream lineage DAG edges (source -> dataset -> pipeline -> dataset).
CREATE TABLE IF NOT EXISTS visra_lineage_edges (
    edge_id             TEXT PRIMARY KEY,
    upstream_kind       TEXT NOT NULL CHECK (upstream_kind IN ('source', 'dataset', 'pipeline')),
    upstream_id         TEXT NOT NULL,
    downstream_kind     TEXT NOT NULL CHECK (downstream_kind IN ('dataset', 'pipeline', 'object_type')),
    downstream_id       TEXT NOT NULL,
    relation            TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (upstream_kind, upstream_id, downstream_kind, downstream_id, relation)
);
