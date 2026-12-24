# Visra Launch Kit (`v0.6.0`)

Ready-to-post, hype-free drafts you can copy and publish directly. Attach `docs/assets/visra-preview.gif` (or `explorer.png` + `assistant.png`) where supported.

---

## 1. Show HN (Hacker News)

**Title:**
`Show HN: Visra – Open-source Foundry + AIP on PostgreSQL 17 with write fences & taint gates`

**Body:**
I built Visra (Apache-2.0, TypeScript + PostgreSQL 17) as an open-source Foundry + AIP platform that starts from the unglamorous correctness problems most clones and AI-agent stacks skip:

- **Journal-first ledger + `FOR UPDATE` write fences:** When an external ERP/API call times out mid-flight, Visra records `UNKNOWN_OUTCOME` and freezes the entity until reconciled or resolved with operator evidence — instead of retrying blindly and double-mutating.
- **Field-level taint gate for AI agents:** LLMs (Gemini, OpenAI, Anthropic, or local Ollama — zero extra SDK deps) can query visible objects/datasets and traverse links, but can never execute writes directly. Proposed actions land in a durable four-eyes Approvals queue bound to an exact canonical `planHash`.
- **Pre-pagination visibility pushdown + `visra_ro` separation:** All reads, analytics, connectors, and reconcilers use a separate `SELECT`-only Postgres role. Unauthorized targets return `404` (identical to absent rows) even when fenced.
- **One process + PostgreSQL 17:** Safe read-only SQL pipelines (no `exec()`/`eval()`), CSV/REST/Postgres connectors, lineage DAG, saved views, clickable BFS relationship graph, and a strict-CSP workspace UI (zero `innerHTML`, zero `localStorage`).

Repo: https://github.com/EleshVaishnav/Visra
3-min quickstart: `node dist/src/main.js --role=cli init ./my-domain`

Explicit non-goals & unresolvable trade-offs are documented right in the README (no Gotham surveillance/OSINT maps, no Apollo fleet deployment, single external mutation ceiling per action). I'd love feedback from anyone who has wrestled with idempotency, ontology writeback, or taint gating in production.

---

## 2. Reddit (`r/selfhosted` / `r/postgres`)

**Title:**
`I built Visra: an open-source Palantir Foundry + AIP platform that runs on 1 Node process + PostgreSQL 17 (Apache-2.0)`

**Body:**
Instead of spinning up Elasticsearch + Kafka + Redis + OPA + Cube, Visra runs the core Foundry + AIP stack on **TypeScript (Node 24+) + PostgreSQL 17** with just `pg` as a runtime dependency:

- **Workspace UI (`/ui`)**: Object Explorer with clickable multi-hop BFS graph, schema-driven Action forms, CSV / SSRF-guarded REST / read-only Postgres connectors, safe SQL pipelines + SVG lineage DAG, Analytics bar charts, Saved Views, and an AIP Assistant tab.
- **Correctness first**: Journal-first action ledger, `FOR UPDATE` write fences (verified with a 12-way parallel race test against live Postgres 17), separate `visra` (write) and `visra_ro` (`SELECT`-only) roles.
- **Safe AI agents**: BYOK Gemini / OpenAI / Anthropic / Ollama. The LLM can investigate visible rows and propose actions, which always enter **Approvals** as `PENDING` bound to exact `planHash`.
- **3-minute start**: `visra --role=cli init ./my-domain` scaffolds a real bundle + `schema.sql`, or run `infra/compose/docker-compose.yml`.

GitHub: https://github.com/EleshVaishnav/Visra

Honest caveats: single external mutation per action (no cross-system saga engine), Gotham/Apollo out of scope, and token auth is currently CLI-minted HMAC Bearer tokens (OIDC/SSO not built yet). Curious what connectors or auth features you'd need first!

---

## 3. X / Twitter Thread

1/ Most “open-source Palantir Foundry” repos build a graph UI and skip every hard correctness problem.

I built **Visra** (`v0.6.0`, Apache-2.0) — open-source Foundry + AIP on **1 Node process + PostgreSQL 17**.
https://github.com/EleshVaishnav/Visra
*(attach `docs/assets/visra-preview.gif`)*

2/ What breaks first when AI agents touch real ERP/API data?
- Flaky writes time out → blind retries double-charge or double-cancel
- Prompt injection in DB text triggers writes
- Unauthorized callers leak row existence via counts/errors

Visra treats those as core DB invariants, not afterthoughts.

3/ Under the hood:
- Journal-first action ledger + `FOR UPDATE` write fences (`12`-way Postgres race test: 1 dispatch, 11 fenced)
- Separate `SELECT`-only `visra_ro` role
- Field-level taint gate: LLMs only queue `PENDING` approvals bound to exact `planHash`
- Strict CSP UI, zero `innerHTML`, zero `localStorage`

4/ And it's actually usable:
- Explorer + clickable multi-hop BFS graph + Saved Views
- CSV, SSRF-guarded REST JSON & read-only Postgres connectors
- Safe SQL pipelines (zero `exec()`) + SVG Lineage DAG
- BYOK Gemini / OpenAI / Anthropic / Ollama (live-tested against Gemini Interactions v1beta!)

5/ Scaffold a working workspace in ~3 minutes:
`node dist/src/main.js --role=cli init ./my-domain`

No Gotham surveillance, no Apollo fleet ops, no vaporware stubs — just clean operational ontology + safe AI actions on Postgres 17.
Feedback & PRs welcome!
