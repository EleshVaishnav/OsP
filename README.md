# Visra

> *"An open-source, Postgres-backed operational ontology & Foundry-style data/action engine—fail-closed, auditable, zero toy stubs."*

**Status:** **`v0.5.0`** — Production-hardened release of all 4 Foundry + AIP stages on TypeScript / Node 24+ + PostgreSQL 17. See [`docs/quickstart.md`](docs/quickstart.md) to deploy in minutes and [`ROADMAP.md`](ROADMAP.md) for scope (Gotham surveillance & Apollo fleet-ops stay out of scope).
- **Stage 1 (`v0.1.1`):** Journal-first atomic Postgres ledger, `FOR UPDATE` write fences, separate `visra`/`visra_ro` roles, HMAC-SHA256 auth & revocation, action-side taint gate, durable four-eyes approvals, Zone 1 → Zone 2 staging/promotion, SSRF-guarded HTTP adapter, bounded MCP stdio, minimal Operator Console (`/ui`).
- **Stage 2 (`v0.2.0`):** Persistent Ontology Link Graph (`create`, real `delete`, forward/reverse, visibility-scoped multi-hop BFS), RFC-4180 CSV & SSRF-guarded REST JSON connectors (`ds_*` tables), safe read-only SQL Pipeline Engine (zero `exec()`), visibility-scoped Lineage DAG (`source → dataset → pipeline → dataset`), and live 12-way Postgres write-fence race verification.
- **Stage 3 (`v0.3.0`):** Full Foundry Workspace UI at `/ui` (strict CSP, zero `innerHTML`, zero `localStorage`, zero inline styles/scripts, zero Chrome DevTools a11y warnings): **Explorer** (filter + inspector + responsive SVG BFS graph), **Actions** (schema-driven governed forms), **Pipelines** (CSV/REST ingest, SQL pipelines, preview, runs, human-readable SVG Lineage DAG), **Analytics** (visibility-scoped `GROUP BY COUNT` + SVG bar chart), plus unified **Approvals**, **Frozen queue**, **Staging**, and **Audit log**.
- **Stage 4 (`v0.4.0`):** Multi-provider AIP (AI Agent Layer) with zero extra SDK bloat (`gemini` Interactions API v1beta, `openai`, `anthropic`, and local `ollama`), SSRF-guarded base URLs, visibility-scoped bounded read tools, exact `planHash` action proposals routed exclusively to **Approvals** (never direct writes), durable `visra_aip_runs` history, and the **Assistant** tab in `/ui`.
- **Release Polish (`v0.5.0`):** Full 4-migration `docker-compose.yml` with automatic least-privilege `visra_ro` bootstrap (`init-ro-role.sh`), updated `.env.example`, Node 24-native CI actions (`checkout@v7` / `setup-node@v7`), tab-switch banner/scroll polish, quickstart domain bundle guide, and verified workspace screenshots.

## Workspace Preview

| Explorer & Multi-Hop BFS Graph | Pipelines & Lineage DAG |
|---|---|
| ![Visra Explorer and BFS relationship graph](docs/assets/explorer.png) | ![Visra Pipelines and SVG lineage DAG](docs/assets/pipelines.png) |

| Analytics (Read-Only Aggregations) | Assistant (AIP + Queued Approval Proposals) |
|---|---|
| ![Visra Analytics bar chart](docs/assets/analytics.png) | ![Visra AIP Assistant with tool trace and approval proposal](docs/assets/assistant.png) |

*(Start in 5 minutes: see [`docs/quickstart.md`](docs/quickstart.md) for PostgreSQL setup, a complete `VISRA_CONTRACT_MODULE` example, and `docker compose` usage.)*

*(Upstream RFC in `docs/rfc/` is archived/skipped per updated [ADR-0004](docs/adr/0004-repo-strategy-rfc-then-single-package.md).)*

## Commands

```bash
npm install
npm test                                    # Boundary check + strict TypeScript build + full test suite
npm run cli -- migrate                      # Apply all sorted migrations/*.sql to DATABASE_URL
npm run cli -- export-ir --contract=<file>  # Emit SQL DDL + JSON Schema + LossReport (add --allow-lossy if closures exist)
npm run cli -- mint-token --actor=user:ops --roles=ops --ttl-seconds=3600 --attr=region=EU
npm run cli -- revoke-token <tokenId> <reason>
VISRA_CONTRACT_MODULE=<file> npm start      # HTTP API server + Operator Console at /ui (fail-closed)
npm run start:mcp                           # Bounded MCP stdio (requires VISRA_MCP_TOKEN)
VISRA_CONTRACT_MODULE=<file> npm run start:reconciler  # Read-only reconciler loop
```

### Stage 2 HTTP Endpoints (Authenticated Bearer Token)

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/ontology/links` | Persist a visibility-marked link between two objects |
| `DELETE /api/v1/ontology/links` | Permanently delete a link (returns `404` if missing or hidden) |
| `GET /api/v1/ontology/objects/:type/:pk/links/:linkName` | Single-hop traversal (`?direction=forward\|reverse&limit=50`) |
| `POST /api/v1/ontology/traverse` | Bounded visibility-scoped multi-hop BFS (`maxDepth <= 4`, `maxNodes <= 200`) |
| `POST /api/v1/connectors/csv` | Ingest RFC-4180 CSV into an atomic `ds_*` Postgres table |
| `POST /api/v1/connectors/rest` | SSRF-guarded REST JSON array connector (requires `VISRA_CONNECTOR_ALLOWED_ORIGINS`) |
| `GET /api/v1/datasets` | List visible materialized datasets |
| `POST /api/v1/pipelines` | Register a safe read-only `SELECT`/`WITH` SQL pipeline |
| `POST /api/v1/pipelines/:id/run` | Materialize pipeline output atomically and record run history |
| `GET /api/v1/lineage` | Visibility-scoped `source → dataset → pipeline → dataset` lineage DAG |

### Stage 3 Workspace & Analytics Endpoints (Authenticated Bearer Token)

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/schema` | Active actor identity + registered object types, action types, and feature flags |
| `POST /api/v1/objects/:type/aggregate` | Pre-grouped visibility-scoped `GROUP BY COUNT` over objects (max 25 buckets) |
| `GET /api/v1/datasets/:name/rows` | Visibility-scoped read-only dataset preview (`?limit=25`, max 50) |
| `POST /api/v1/datasets/:name/aggregate` | Visibility-scoped `GROUP BY COUNT` over datasets (max 25 buckets) |
| `GET /api/v1/pipelines` | List visible SQL pipelines |
| `GET /api/v1/pipeline-runs` | List visible pipeline run history (`?pipelineId=...&limit=30`) |

### Stage 4 AIP (AI Agent Layer) Endpoints & Configuration

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/aip/ask` | Run a bounded (`<= 5` steps) visibility-scoped investigation; proposals enter `Approvals` as `PENDING` with exact `planHash` (`503` if unconfigured) |
| `GET /api/v1/aip/runs` | List persisted investigation runs visible to the caller (`?limit=20`) |

Optional environment variables to enable Stage 4 (all unset by default — fail-closed):
- `VISRA_AIP_PROVIDER`: `gemini` | `openai` | `anthropic` | `ollama`
- `VISRA_AIP_API_KEY`: required for `gemini`, `openai`, and `anthropic`
- `VISRA_AIP_MODEL`: optional override (defaults: `gemini-3.8-flash`, `gpt-4.1-mini`, `claude-sonnet-4-20250514`, `llama3.2`)
- `VISRA_AIP_BASE_URL`: optional override (`https://` required unless origin appears in `VISRA_AIP_ALLOWED_ORIGINS`)
- `VISRA_AIP_ALLOWED_ORIGINS`: comma-separated `http://` allowlist (e.g. `http://127.0.0.1:11434` for local Ollama)

### Live PostgreSQL 17 Tests

```bash
VISRA_LIVE_PG_URL="postgres://visra:...@127.0.0.1:5432/visra" \
VISRA_LIVE_PG_RO_URL="postgres://visra_ro:...@127.0.0.1:5432/visra" \
npm test
```

## Three Unresolvable Trade-Offs (Read First)

1. **Liveness vs. safety under `UNKNOWN_OUTCOME`:** Indefinite write fences stall hot entities; auto-expiring them risks duplicate side effects; external edits bypassing the sidecar break the fence entirely.
2. **Single-effect honesty vs. multi-system workflows:** Capping actions at one external mutation pushes cross-system sagas out to humans or external orchestrators (e.g., Windmill).
3. **Code vs. real-world entropy:** Software invariants cannot solve read-side aggregation inference (`arXiv:2605.05440`), untrusted free text living inside ERP columns (`arXiv:2601.11893`), or replace Forward Deployed Engineers, domain stewardship, and task-based "time-to-answer" evaluation.

## Contents

| Path | Purpose |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | 6-layer architecture, Action Ledger state machine, invariants `I1`–`I8`, non-goals, and collapsed Day-1 layout |
| [`docs/quickstart.md`](docs/quickstart.md) | Step-by-step PostgreSQL 17 setup, `VISRA_CONTRACT_MODULE` domain bundle guide, `docker compose`, and AIP config |
| [`ROADMAP.md`](ROADMAP.md) | Stages 1–4 Foundry + AIP roadmap status |
| [`SECURITY.md`](SECURITY.md) | Threat model, fail-closed guarantees, taint-gate boundary, and explicit security non-goals |
| [`docs/adr/`](docs/adr/) | Locked Architecture Decision Records (`0001`–`0004`) |
| [`docs/rfc/0001-operational-ontology-hardening-rfc.md`](docs/rfc/0001-operational-ontology-hardening-rfc.md) | Ready-to-post 7-day RFC draft for `gura105/operational-ontology` |
| [`conformance/crash-matrix/`](conformance/crash-matrix/kill-process-and-revocation-matrix.md) | Stress Test #1: Kill-Process & Revocation Race Matrix (`I1`, `I2`, `I5`) |
| [`conformance/auth-leak-oracle/`](conformance/auth-leak-oracle/existence-oracle-and-taint-audit.md) | Stress Test #2: Pre-Pagination Existence-Oracle & Free-Text Taint Audit (`I4`, `I6`) |
| [`conformance/code-to-ir-audit/`](conformance/code-to-ir-audit/ten-action-loss-audit.md) | Stress Test #3: 10-Action Code-to-IR Loss Audit (`I7`, `I8`) |

## License

Licensed under the [Apache License 2.0](LICENSE).
