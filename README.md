# Visra

**Open-source Foundry Ontology & Action Firewall for AI Agents — on PostgreSQL 17, with an optional embedded DuckDB/Parquet lakehouse.**

Connect data, model typed ontology objects and links, run read-only SQL pipelines with lineage, inspect records in a strict-CSP workspace UI, query Parquet snapshots with DuckDB, and let LLMs propose actions without letting an AI agent or failed network call write directly to your system of record.

![Visra Workspace Preview — Explorer, Pipelines, Analytics, and AIP Assistant](docs/assets/visra-preview.gif)

---

## Why Visra Exists

Most open-source “Foundry clones” and AI-agent frameworks build the flashy UI first and skip the hard correctness problems that make operational systems safe in production. Visra flips that order:

| Problem | Typical OSS Clone / Agent Stack | Visra (`v1.1.0`) |
|---|---|---|
| Flaky external API write times out | Retries blindly → duplicate side effect | **Journal-first ledger** + canonical `FOR UPDATE` **write fence** (`UNKNOWN_OUTCOME` freezes entity until resolved with evidence) |
| AI reads prompt-injection text inside a DB column | Executes tool call directly | **Field-level taint gate** — LLM can only queue `PENDING` approvals bound to an exact canonical **`planHash`** |
| Unauthorized user queries a filtered table | Pagination counts or error codes leak existence | **Pre-pagination SQL visibility pushdown** + separate `SELECT`-only `visra_ro` role (hidden rows return `404`, identical to absent) |
| Multi-step workflows corrupt partial state | Mixed local + remote writes | **Single external mutation ceiling (`I3`)** + Zone 1 staging → atomic Zone 2 human promotion |
| Heavy infrastructure sprawl | Kafka + Elasticsearch + Redis + OPA + Cube | **1 TypeScript/Node 24+ process + PostgreSQL 17** (`1` required runtime dep: `pg`; optional `@duckdb/node-api` for Parquet OLAP) |

> **Scope honesty:** Visra implements the **Foundry + AIP** core (data, ontology, pipelines, workspace UI, governed actions, AI agent). Gotham surveillance/OSINT maps and Apollo military/air-gapped fleet ops are intentionally **out of scope**.

---

## 3-Minute Quickstart

Scaffold a standalone domain workspace (keeps `src/` 100% fail-closed with zero hardcoded demo objects):

```bash
git clone https://github.com/EleshVaishnav/Visra.git
cd Visra
npm install && npm run build

# 1. Scaffold a real starter domain bundle + Postgres schema
node dist/src/main.js --role=cli init ./my-domain
# (Or run the standalone zero-dep scaffolder in-repo; not yet published to npm:)
# node packages/create-visra/bin/create-visra.mjs ./my-visra-app

# 2. Configure PostgreSQL 17 (separate visra & SELECT-only visra_ro roles)
cp .env.example .env.local   # fill real passwords + 32-byte signing key
set -a && source .env.local && set +a
node dist/src/main.js --role=cli migrate
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f ./my-domain/schema.sql

# 3. Mint an operator token scoped to your markings
node dist/src/main.js --role=cli mint-token \
  --actor=human:ops-1 --roles=ops,visra_operator \
  --ttl-seconds=3600 --attr=region=EU --attr=classification=RESTRICTED

# 4. Boot the server & open http://127.0.0.1:8080/ui
VISRA_CONTRACT_MODULE=./my-domain/bundle.mjs npm start
```

Full walkthrough (including `docker compose`, external HTTP adapters, and Gemini/OpenAI/Anthropic/Ollama AIP setup): **[`docs/quickstart.md`](docs/quickstart.md)**.

---

## Workspace Tour

| Explorer (Objects + Interactive Multi-Hop BFS Graph) | Pipelines (CSV / REST / Postgres + Lineage DAG) |
|---|---|
| ![Visra Explorer and BFS relationship graph](docs/assets/explorer.png) | ![Visra Pipelines and SVG lineage DAG](docs/assets/pipelines.png) |

| Analytics (Read-Only Aggregations + Saved Views) | Assistant (Multi-Provider AIP + PlanHash Approvals) |
|---|---|
| ![Visra Analytics bar chart](docs/assets/analytics.png) | ![Visra AIP Assistant with tool trace and approval proposal](docs/assets/assistant.png) |

Every tab runs under strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'`), **zero `innerHTML`**, **zero `localStorage`/cookies**, and **zero Chrome DevTools accessibility warnings**.

---

## What's Inside (`v1.1.0`)

- **Core Action & Guardrail Engine (`v0.1.1`):** Journal-first atomic Postgres ledger, `FOR UPDATE` write fences, separate `visra`/`visra_ro` roles, HMAC-SHA256 auth & revocation, taint gate, four-eyes approvals, Zone 1 → Zone 2 staging/promotion, SSRF-guarded HTTP adapter, bounded MCP stdio.
- **Data, Ontology & SQL Pipelines (`v0.2.0`):** Persistent link graph (`create`, real `delete`, forward/reverse, visibility-scoped multi-hop BFS), RFC-4180 CSV & SSRF-guarded REST JSON connectors, safe read-only `SELECT`/`WITH` SQL pipeline engine (zero `exec()`/`eval()`), lineage DAG, and live 12-way Postgres write-fence race test.
- **Foundry Workspace UI (`v0.3.0`):** **Explorer**, **Actions**, **Pipelines**, **Analytics**, **Approvals**, **Frozen queue**, **Staging**, and **Audit log**.
- **Multi-Provider AIP (`v0.4.0`):** Bring-your-own-key **Gemini** (Interactions `v1beta`), **OpenAI**, **Anthropic**, and local **Ollama** — zero extra SDK bloat, bounded tool loop, durable `visra_aip_runs`, and **Assistant** tab.
- **Hardening & Live Gemini Verification (`v0.5.0`):** Fixed live Gemini `model_output` step parsing, full 4-migration `docker-compose.yml` with automatic `visra_ro` role bootstrap, Node 24-native CI (`checkout@v7` / `setup-node@v7`), screenshots, and quickstart guide.
- **Onboarding & Foundry Polish (`v0.6.0`):** `visra --role=cli init <dir>` scaffolder, read-only **`postgres` source connector** (blocks internal `visra_*` tables), persistent **Saved Views** (`explorer` & `analytics`), **clickable BFS graph nodes** to pivot across linked objects, CI **`docker build` + `docker compose config`** verification, and ready-to-post launch kit.
- **Cluster Layer 1 — Horizontal Scale Core (`v0.7.0`):** Multi-node runtime on PostgreSQL 17 ([`CLOUD_ROADMAP.md`](CLOUD_ROADMAP.md)): monotonic fencing-token leader election (`visra_leader_leases`), node heartbeat registry (`visra_cluster_nodes`), `FOR UPDATE SKIP LOCKED` job queue with retries/backoff/DLQ (`visra_job_queue`), optional read-replica round-robin routing (`DATABASE_READ_REPLICA_URLS`), `--role=worker` mode, Kubernetes `/healthz` + `/readyz` probes, and auth-gated Prometheus `/metrics`.
- **Cluster Layer 2 — Kubernetes & Observability (`v0.8.0`):** Hardened Helm chart (`infra/helm/visra/`) separating `api`, `worker`, and leader-elected `reconciler` Deployments (non-root `runAsUser: 1000`, `readOnlyRootFilesystem: true`, `drop: ["ALL"]`, HPA, PDB, split egress/API-ingress `NetworkPolicy`, optional `ServiceMonitor`), zero-dep W3C `traceparent` propagation + secret-redacting structured JSON logs (`src/observability/index.ts`), and CI `helm lint --strict` + `kubeconform` validation.
- **Cluster Layers 3 & 4 — S3 SigV4, OIDC/JWKS & Multi-Cloud Terraform (`v1.0.0`):** Zero-dep S3-compatible object storage connector (`src/storage/s3.ts`: AWS S3 / GCS Interop / MinIO / R2, CSV/JSON/NDJSON, `POST /api/v1/connectors/s3`), zero-dep RS256 OIDC/JWKS verifier (`src/policy/oidc.ts`), and AWS/GCP/Azure Terraform modules (`infra/terraform/`) validated in CI via `terraform fmt -check` + `terraform validate`.
- **DuckDB/Parquet Lakehouse & Scaffolder (`v1.1.0`):** Optional `@duckdb/node-api` analytical engine (`src/lakehouse/index.ts`) sandboxed with `allowed_directories`, `enable_external_access = false`, and `lock_configuration = true` (`GET /api/v1/lakehouse/files`, `POST /api/v1/lakehouse/export-dataset`, `POST /api/v1/lakehouse/query`), zero-dep `packages/create-visra` workspace generator (in-repo; not yet published to npm), and an `anti-hype`-checked launch draft at `docs/launch-post.md`.

---

## API Surface (Authenticated Bearer Token)

| Area | Endpoints |
|---|---|
| Discovery & Objects | `GET /api/v1/schema`, `GET /api/v1/objects/:type/:pk`, `POST /api/v1/objects/:type/search`, `POST /api/v1/objects/:type/aggregate` |
| Actions & Governance | `POST /api/v1/actions/:name/execute`, `GET/POST /api/v1/approvals`, `POST /api/v1/approvals/:id/decide`, `GET /api/v1/reconcile-queue`, `POST /api/v1/reconcile-queue/:id/resolve`, `GET /api/v1/audit`, `POST /api/v1/tokens/revoke` |
| Staging (Zone 1 → 2) | `GET/POST /api/v1/staging`, `PATCH /api/v1/staging/:id/retype`, `POST /api/v1/staging/:id/promote` |
| Ontology Graph | `POST/DELETE /api/v1/ontology/links`, `GET /api/v1/ontology/objects/:type/:pk/links/:linkName`, `POST /api/v1/ontology/traverse` |
| Connectors, Pipelines & Lineage | `POST /api/v1/connectors/csv`, `POST /api/v1/connectors/rest`, `POST /api/v1/connectors/postgres`, `POST /api/v1/connectors/s3`, `GET /api/v1/datasets`, `GET /api/v1/datasets/:name/rows`, `POST /api/v1/datasets/:name/aggregate`, `GET/POST /api/v1/pipelines`, `POST /api/v1/pipelines/:id/run`, `GET /api/v1/pipeline-runs`, `GET /api/v1/lineage` |
| Lakehouse (`v1.1.0`, optional) | `GET /api/v1/lakehouse/files`, `POST /api/v1/lakehouse/export-dataset`, `POST /api/v1/lakehouse/query` (operator role only; `503` when unconfigured) |
| Saved Views | `GET/POST /api/v1/views`, `DELETE /api/v1/views/:viewId` |
| AIP Agent | `POST /api/v1/aip/ask`, `GET /api/v1/aip/runs` |
| Cluster & Jobs (`v0.7.0`) | `GET /healthz`, `GET /readyz`, `GET /metrics` (token-gated), `GET /api/v1/cluster/status`, `GET/POST /api/v1/jobs`, `POST /api/v1/pipelines/:id/enqueue` |

*(Only `GET /health`, `GET /favicon.ico`, and static `/ui` assets are unauthenticated.)*

---

## Commands & Live Postgres Tests

```bash
npm run cli -- init ./my-domain               # Scaffold a starter domain bundle + schema.sql
npm run cli -- migrate                        # Apply sorted migrations/001..005.sql
npm run cli -- export-ir --contract=<file>    # Emit SQL DDL + JSON Schema + LossReport
npm run cli -- mint-token --actor=<id> --roles=<r1,r2> --ttl-seconds=3600 --attr=region=EU
npm run cli -- revoke-token <tokenId> <reason>
VISRA_CONTRACT_MODULE=<file> npm start        # HTTP server + Workspace UI (/ui)
npm run start:mcp                             # Bounded MCP stdio (requires VISRA_MCP_TOKEN)
VISRA_CONTRACT_MODULE=<file> npm run start:reconciler

VISRA_LIVE_PG_URL="postgres://visra:...@127.0.0.1:5432/visra" \
VISRA_LIVE_PG_RO_URL="postgres://visra_ro:...@127.0.0.1:5432/visra" \
npm test                                      # Boundary checks + strict tsc + full test suite
```

---

## Three Unresolvable Trade-Offs (Read First)

1. **Liveness vs. safety under `UNKNOWN_OUTCOME`:** Indefinite write fences stall hot entities; auto-expiring them risks duplicate side effects; external edits bypassing Visra break the fence entirely.
2. **Single-effect honesty vs. multi-system workflows:** Capping actions at one external mutation pushes cross-system sagas out to humans or external orchestrators (e.g., Windmill).
3. **Code vs. real-world entropy:** Software invariants cannot solve read-side aggregation inference (`arXiv:2605.05440`), untrusted free text living inside ERP columns (`arXiv:2601.11893`), or replace domain stewardship and Forward Deployed Engineers.

## Deep Architecture & Docs

| Path | Purpose |
|---|---|
| [`docs/quickstart.md`](docs/quickstart.md) | PostgreSQL 17 setup, `VISRA_CONTRACT_MODULE` guide, `docker compose`, and AIP env vars |
| [`docs/launch-kit.md`](docs/launch-kit.md) | Earlier Show HN, Reddit, and X draft kit |
| [`docs/launch-post.md`](docs/launch-post.md) | Fact-checked launch draft gated by `anti-hype` `check.py` |
| [`ROADMAP.md`](ROADMAP.md) | Release history (`v0.1.0` → `v1.1.0`) |
| [`CLOUD_ROADMAP.md`](CLOUD_ROADMAP.md) | Distributed cluster & multi-cloud stack roadmap (Layers 1–4) |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | 6-layer architecture, ledger state machine, invariants `I1`–`I8`, and non-goals |
| [`SECURITY.md`](SECURITY.md) | Threat model, fail-closed guarantees, taint-gate boundary, and security non-goals |
| [`docs/adr/`](docs/adr/) | Architecture Decision Records (`0001`–`0004`) |
| [`conformance/`](conformance/) | Stress-test matrices: crash/revocation, existence-oracle/taint, and 10-action IR loss audit |

## License

Licensed under the [Apache License 2.0](LICENSE).
