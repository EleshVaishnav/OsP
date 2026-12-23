# ADR-0004: Repo Strategy = Standalone Compact 1-Package Postgres Repo

- **Status:** Locked — Updated to Standalone (2026-12-23)
- **Context:** Evaluated (a) standalone repo immediately, (b) upstream RFC/PRs to `gura105/operational-ontology`, and (c) dual-track (open spec + standalone in parallel). Because `gura105/operational-ontology` is MIT-licensed and explicitly scoped as SQLite + synchronous single-writer, the maintainer chose to proceed directly as standalone **Visra** (Apache-2.0) without waiting on an upstream RFC gate.
- **Decision:**
  1. Build **Visra** as a **Standalone Postgres-backed repo** (`https://github.com/EleshVaishnav/Visra`, Apache-2.0), attributing the 4-property Operational Ontology pattern conceptually to Palantir Foundry / `gura105/operational-ontology` (MIT) without copying code.
  2. **Collapsed Day-1 layout:** **1 compact TypeScript package** with **1 entrypoint** (`--role=server|mcp|reconciler|cli`) and lint-enforced acyclic `src/` modules (`contract`, `policy`, `taint`, `staging`, `query`, `ledger`, `adapters`, `export`). Extract `contract/` only when an external repo consumes it.
  3. Keep `docs/rfc/0001-operational-ontology-hardening-rfc.md` archived as historical context (`status: skipped`).
- **Rejected:**
  - *Dual-track:* Splits solo-maintainer focus into two half-baked artifacts.
  - *Day-0 8-package/3-app monorepo:* Premature packaging before invariants pass conformance tests.
  - *Waiting on upstream RFC:* Unnecessary delay given MIT licensing and clear scope divergence (multi-writer Postgres + fail-closed auth vs. SQLite educational reference).
- **Residual Cost:** Standalone launch carries cold-start distribution risk against established OSS projects.
