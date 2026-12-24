# Visra Roadmap — Full Open-Source Foundry + AIP

> **Philosophy:** One clean, auditable TypeScript + Postgres engine (never 25 empty microservice stubs). Every shipped stage is real, tested against live PostgreSQL 17, and verified in CI.
> **Out of Scope:** Gotham surveillance/OSINT maps and Apollo military/air-gapped fleet deployment.

| Stage | Foundry + AIP Capability | Status |
|---|---|---|
| **Stage 1 · Core Action & Guardrail Engine** | Journal-first atomic Postgres ledger (`PgLedgerStore`), canonical `FOR UPDATE` write fences, separate `visra`/`visra_ro` roles, adapter capability tiers + SSRF-guarded HTTP adapter, HMAC-SHA256 auth & revocation, action-side taint gate, durable four-eyes approvals, Zone 1 → Zone 2 staging/promotion, fail-closed `VISRA_CONTRACT_MODULE` loader, bounded MCP stdio, CSP-hardened Operator Console (`/ui`), `Dockerfile`, GitHub Actions CI. | **DONE (`v0.1.1`)** |
| **Stage 2 · Real Data & Ontology Engine** | Postgres Link Graph (`create`, real `delete`, forward/reverse & visibility-scoped multi-hop BFS traversal), safe CSV & SSRF-guarded REST JSON connectors into typed `ds_*` Postgres tables, safe read-only SQL Pipeline Engine (zero `exec()`), Lineage DAG (`source → dataset → pipeline → dataset`), and live 12-way multi-writer Postgres concurrency verification. | **DONE (`v0.2.0`)** |
| **Stage 3 · Full Foundry Workspace UI** | Expand `/ui` into real apps backed by the live API: **Object Explorer** (browse, filter, click links/graph), **Action Forms** (submit governed actions), **Pipeline & Lineage Graph View** (visual DAG + run history), and **Analytics / Aggregations View**. | **DONE (`v0.3.0`)** |
| **Stage 4 · Full AIP (AI Agent Layer)** | Bring-your-own-key LLM integration (Gemini / Claude / OpenAI / Ollama) wired directly to Visra's **Ontology + bounded MCP tools + free-text taint gate + durable human approval queue** — natural-language investigation over live objects and audited action proposals. | **DONE (`v0.4.0`)** |
