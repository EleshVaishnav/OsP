# Visra Roadmap — Full Open-Source Foundry + AIP

> **Philosophy:** One clean, auditable TypeScript + Postgres engine (never 25 empty microservice stubs). Every shipped stage is real, tested against live PostgreSQL 17, and verified in CI.
> **Out of Scope:** Gotham surveillance/OSINT maps and Apollo military/air-gapped fleet deployment.

| Stage / Release | Foundry + AIP Capability | Status |
|---|---|---|
| **Stage 1 · Core Action & Guardrail Engine** | Journal-first atomic Postgres ledger (`PgLedgerStore`), canonical `FOR UPDATE` write fences, separate `visra`/`visra_ro` roles, adapter capability tiers + SSRF-guarded HTTP adapter, HMAC-SHA256 auth & revocation, action-side taint gate, durable four-eyes approvals, Zone 1 → Zone 2 staging/promotion, fail-closed `VISRA_CONTRACT_MODULE` loader, bounded MCP stdio, minimal Operator Console (`/ui`), `Dockerfile`, GitHub Actions CI. | **DONE (`v0.1.1`)** |
| **Stage 2 · Real Data & Ontology Engine** | Postgres Link Graph (`create`, real `delete`, forward/reverse & visibility-scoped multi-hop BFS traversal), safe CSV & SSRF-guarded REST JSON connectors into typed `ds_*` Postgres tables, safe read-only SQL Pipeline Engine (zero `exec()`), Lineage DAG (`source → dataset → pipeline → dataset`), and live 12-way multi-writer Postgres concurrency verification. | **DONE (`v0.2.0`)** |
| **Stage 3 · Full Foundry Workspace UI** | Daylight Blueprint `/ui` workspace under strict CSP: **Object Explorer** (browse, filter, SVG BFS graph), **Action Forms**, **Pipelines & Lineage DAG View**, **Analytics / Aggregations View**, plus unified **Approvals**, **Frozen queue**, **Staging**, and **Audit log**. | **DONE (`v0.3.0`)** |
| **Stage 4 · Full AIP (AI Agent Layer)** | Bring-your-own-key multi-provider REST engine (`gemini` Interactions `v1beta`, `openai`, `anthropic`, `ollama`) wired to bounded visibility-scoped tools, taint-gated `planHash` approval proposals, durable `visra_aip_runs`, and the **Assistant** tab in `/ui`. | **DONE (`v0.4.0`)** |
| **Hardening & Live Gemini Verification** | Live Gemini Interactions `model_output` fix, full 4-migration `docker-compose.yml` with `visra_ro` bootstrap (`init-ro-role.sh`), Node 24-native CI (`checkout@v7` / `setup-node@v7`), screenshots, and quickstart guide. | **DONE (`v0.5.0`)** |
| **Adoptability & Foundry Polish** | Product-first `README.md` + animated preview GIF + launch kit, `visra --role=cli init <dir>` 3-min scaffolder, read-only `postgres` source connector, persistent **Saved Views** (`explorer` & `analytics`), clickable BFS graph node pivoting, and CI **`docker build` + `compose config`** verification. | **DONE (`v0.6.0`)** |
| **Cluster Layer 1 · Horizontal Scale Core** | Monotonic fencing-token leader election (`visra_leader_leases`), heartbeat registry (`visra_cluster_nodes`), distributed `FOR UPDATE SKIP LOCKED` job queue with backoff/DLQ (`visra_job_queue`), optional read-replica router (`DATABASE_READ_REPLICA_URLS`), `--role=worker` mode, `/healthz` + `/readyz` probes, auth-gated Prometheus `/metrics`. See [`CLOUD_ROADMAP.md`](CLOUD_ROADMAP.md) for Layers 2–4. | **DONE (`v0.7.0`)** |
| **Cluster Layer 2 · Kubernetes & Observability** | Hardened Helm chart (`infra/helm/visra/`) for `api`, `worker`, and leader-elected `reconciler` Deployments (non-root, read-only FS, `drop: ALL`, HPA, PDB, NetworkPolicy, ServiceMonitor), zero-dep W3C `traceparent` + secret-redacting JSON logs (`src/observability/index.ts`), and CI `helm lint` + `kubeconform` validation. | **DONE (`v0.8.0`)** |

## Post-`v0.6.0` Candidates (Driven by Real User Feedback)
- Optional OIDC/SSO login + `HttpOnly` browser session cookie (in addition to CLI HMAC Bearer tokens)
- Scheduled / incremental pipeline syncs with watermark tracking
- Prebuilt GHCR container image publishing on git tags
