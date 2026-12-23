# ADR-0004: Repo Strategy = 7-Day Time-Boxed RFC First → Compact 1-Package Standalone Repo

- **Status:** Locked (2026-12-23)
- **Context:** Evaluated (a) standalone repo immediately, (b) upstream RFC/PRs to `gura105/operational-ontology`, and (c) dual-track (open spec + standalone in parallel). Also evaluated Day-0 monorepo sizing (8 packages + 3 apps vs 1 compact package).
- **Decision:**
  1. Post **one** scoped RFC issue to `gura105/operational-ontology` (`docs/rfc/0001-operational-ontology-hardening-rfc.md`) with **zero parallel code** and a **7-calendar-day window**.
  2. Flip immediately to a **Standalone Postgres-backed repo** upon the first trigger: (a) explicit "out of scope" reply, (b) insistence on staying SQLite/sync single-writer, or (c) silence at Day 7.
  3. **Collapsed Day-1 layout:** Start as **1 compact TypeScript package** with **1 entrypoint** (`--role=server|mcp|reconciler|cli`) and lint-enforced acyclic `src/` modules (`contract`, `policy`, `taint`, `staging`, `query`, `ledger`, `adapters`, `export`). Extract `contract/` only when an external repo consumes it.
- **Rejected:**
  - *Dual-track:* Splits solo-maintainer focus into two half-baked artifacts and invites spec bikeshedding before `I1`–`I8` are verified.
  - *Day-0 8-package/3-app monorepo:* Premature packaging before invariants pass on paper.
- **Residual Cost:** Standalone launch carries cold-start distribution risk against established OSS projects.
