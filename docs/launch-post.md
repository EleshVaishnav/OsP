# Visra `v1.1.0` Launch Post (Anti-Hype Checked)

> Draft only. Review before posting anywhere.

## Claim Table

| Claim | Label | Proof |
|---|---|---|
| Journal-first action ledger with `FOR UPDATE` write fences and `UNKNOWN_OUTCOME` handling | `TESTED` | `src/ledger/pg-store.ts`, `tests/live-postgres.test.ts`, `tests/stage2-ontology-pipelines.test.ts` (12-way race test passed locally on PG17) |
| Separate `visra` and `SELECT`-only `visra_ro` PostgreSQL roles with pre-pagination visibility checks | `TESTED` | `src/query/index.ts`, `tests/oracle-and-taint.test.ts`, `tests/live-postgres.test.ts` |
| Action-side taint gate blocks high-impact tainted agent writes unless approved with matching `planHash` | `TESTED` | `src/taint/index.ts`, `tests/oracle-and-taint.test.ts`, `tests/stage4-aip.test.ts` |
| Optional embedded DuckDB + Parquet lakehouse (`@duckdb/node-api`) with `allowed_directories`, `enable_external_access = false`, and `lock_configuration = true` | `TESTED` | `src/lakehouse/index.ts`, `tests/lakehouse-and-create-visra.test.ts` (DuckDB export, list, aggregation, CTE, traversal/symlink/DDL rejections, and PG17 CSV -> Parquet -> DuckDB HTTP round-trip passed locally) |
| Zero-dependency `packages/create-visra` scaffolder generates `.env.local` (`chmod 600`), `bundle.mjs`, `schema.sql`, `docker-compose.yml`, and `lakehouse/` and passes Visra's loader | `TESTED` | `packages/create-visra/bin/create-visra.mjs`, `tests/lakehouse-and-create-visra.test.ts`, `npm pack` (3.4 kB tarball, not published to npm) |
| Multi-provider AIP REST client (Gemini Interactions, OpenAI, Anthropic, Ollama) | `MOCKED` (HTTP fixtures) / Gemini live in `v0.5.0` | `src/aip/index.ts`, `tests/stage4-aip.test.ts` (all 4 providers mocked in test suite; OpenAI, Anthropic, and Ollama not run live in this session) |
| S3 SigV4 connector (`src/storage/s3.ts`) and RS256 OIDC/JWKS verifier (`src/policy/oidc.ts`) | `MOCKED` (local HTTP) | `tests/layer3-s3.test.ts`, `tests/layer4-oidc-terraform.test.ts` (tested against local HTTP servers, not real AWS/GCS/R2 or IdP) |
| Helm chart (`infra/helm/visra/`) and AWS/GCP/Azure Terraform modules (`infra/terraform/`) | `CODE ONLY` (lint/validate only) | `infra/helm/visra/Chart.yaml`, `tests/layer2-observability.test.ts`, `tests/layer4-oidc-terraform.test.ts` (not applied to live clusters or clouds) |
| Single required runtime dependency (`pg`), optional `@duckdb/node-api` | `TESTED` | `package.json` |
| Boundary checks enforce 0 empty files, no `eval`/`Function`/`exec`/`child_process` in `src/`, and acyclic module imports | `TESTED` | `scripts/check-boundaries.mjs` |
| Built with AI assistance | Disclosed | Written and iterated with an AI coding agent under repository review and automated tests |

## Draft

I built Visra (`v1.1.0`, Apache-2.0): an open-source Foundry-style ontology and action firewall for AI agents, written in TypeScript on PostgreSQL 17 with an optional embedded DuckDB/Parquet lakehouse.

Repo: https://github.com/EleshVaishnav/Visra

### Why I built it

Many open-source Foundry attempts focus on graph UIs and skip failure handling when an AI agent or flaky webhook mutates a real system of record. Visra starts with the write-safety and visibility layer first.

### Closest existing tools

- Open-source Foundry-style ontology projects include `HelixDB/helix-foundry`, `u485349-coder/OpenFoundry`, and `pkupt/Ontic` (FastAPI + DuckDB). [proof: README.md]
- Open-source agent firewalls and approval/audit layers include `angshur/agent-ledger`, `pipelab-org/pipelock`, and `agent-wall/agent-wall`. [proof: SECURITY.md]

Visra combines typed ontology objects, SQL pipelines, and an action ledger with `FOR UPDATE` write fences in one Node 24+ TypeScript codebase on PostgreSQL 17.

### What actually works and is tested locally (`TESTED`)

- Journal-first action ledger commits state before external dispatch, uses `FOR UPDATE` entity write fences, and moves ambiguous timeouts to `UNKNOWN_OUTCOME` instead of blindly retrying. [proof: src/ledger/pg-store.ts]
- Separate `visra` (read/write) and `visra_ro` (`SELECT`-only) PostgreSQL roles back pre-pagination visibility checks so hidden rows return `404` like missing rows. [proof: src/query/index.ts]
- Field-level and execution-envelope taint gating blocks tainted high-impact agent writes unless a human approves the exact canonical `planHash`. [proof: src/taint/index.ts]
- Persistent link graph (`create`, `delete`, bounded visibility-scoped BFS), CSV/REST/Postgres connectors, safe read-only `SELECT`/`WITH` SQL pipelines, lineage DAG, and saved views. [proof: src/pipelines/index.ts]
- Optional DuckDB + Parquet lakehouse (`@duckdb/node-api`) exports Postgres datasets to Parquet and runs read-only DuckDB queries inside `allowed_directories`, `enable_external_access = false`, and `lock_configuration = true`. [proof: src/lakehouse/index.ts]
- Standalone zero-dependency scaffolder at `packages/create-visra` generates `.env.local` (`chmod 600` with random CSPRNG secrets), `bundle.mjs`, `schema.sql`, `docker-compose.yml`, and `lakehouse/`. [proof: packages/create-visra/bin/create-visra.mjs]
- Boundary checks enforce zero empty files, no `eval`/`Function`/`exec`/`child_process` inside `src/`, and an acyclic internal module DAG. [proof: scripts/check-boundaries.mjs]
- Core runtime has one required npm dependency (`pg`); `@duckdb/node-api` is optional. [proof: package.json]

### What is mocked or untested against real clouds

- Multi-provider AIP (`src/aip/index.ts`: Gemini, OpenAI, Anthropic, Ollama) is tested with mocked HTTP fixtures in `npm test`; OpenAI, Anthropic, and Ollama were not run against live services in this session. [proof: tests/stage4-aip.test.ts]
- The S3 SigV4 connector and RS256 OIDC/JWKS verifier are tested against local HTTP servers only, not live AWS S3, GCS, R2, or Okta/Entra/Keycloak. [proof: tests/layer3-s3.test.ts] [proof: tests/layer4-oidc-terraform.test.ts]
- The Helm chart (`infra/helm/visra/`) and AWS/GCP/Azure Terraform modules (`infra/terraform/`) pass static checks and CI lint/validate, not live cluster or cloud deployments. [proof: infra/helm/visra/Chart.yaml] [proof: tests/layer4-oidc-terraform.test.ts]

### AI disclosure

AI coding assistance was used heavily to design, write, refactor, and document Visra, with tests run locally against PostgreSQL 17 and DuckDB and validated in GitHub Actions CI. [proof: package.json]

## Limits

- `packages/create-visra` is NOT published to npm yet; running `npx create-visra` from the public registry returns 404 until the maintainer publishes it.
- Parquet files inside `VISRA_LAKEHOUSE_DIR` do not carry per-row PostgreSQL visibility markings, so lakehouse endpoints are restricted to `admin` and `visra_operator` roles.
- Lakehouse SQL blocks remote URIs (`http://`, `https://`, `s3://`), globs, comments, semicolons, DDL/DML, and `read_csv`/`read_json`; it only queries local `.parquet` basenames inside `VISRA_LAKEHOUSE_DIR`.
- External writes bypassing Visra break the write fence; Visra cannot prevent duplicate side effects if another service writes to the same remote record directly.
- Actions are capped at one external mutation (`I3`); multi-system sagas are out of scope.
- Gotham-style surveillance/OSINT maps and Apollo-style air-gapped fleet deployment are out of scope.
- No live AWS, GCP, Azure, Kubernetes, MinIO, OpenAI, Anthropic, or Ollama runs were executed for this release.
- Software guardrails cannot stop read-side inference across aggregate queries or untrusted text stored inside trusted ERP columns.
- Zero external production users, case studies, or public hosted demo instance exist today.

## What was cut and why

- Removed "npx create-visra" from registry install claims because `npm whoami` is unauthenticated and the package is not published on npm. [proof: packages/create-visra/README.md]
- Removed claims of live multi-cloud Kubernetes or S3 compatibility verification because Terraform, Helm, S3 SigV4, and OIDC were not deployed against real cloud accounts. [proof: tests/layer4-oidc-terraform.test.ts]
- Removed novelty wording comparing Visra to existing Foundry-inspired and agent-firewall repositories on GitHub after searching GitHub. [proof: README.md]
