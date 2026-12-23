# Visra

> *"A Postgres-backed action-ledger and write-fence sidecar for single-effect external mutations—not a Palantir clone, query engine, or read-side inference boundary."*

**Status:** Standalone TypeScript / Node 24+ + Postgres backend (`src/` enforces `I1`–`I8` with acyclic modules, HMAC-SHA256 token verification, durable Postgres ledger/staging stores, HTTP API, bounded MCP stdio, reconciler loop, and CLI). *(Upstream RFC in `docs/rfc/` is archived/skipped per updated [ADR-0004](docs/adr/0004-repo-strategy-rfc-then-single-package.md).)*

## Commands

```bash
npm install
npm test                                    # Boundary check + strict TypeScript build + full test suite
npm run cli -- migrate                      # Apply migrations/001_visra_core.sql to DATABASE_URL
npm run cli -- export-ir --contract=<file>  # Emit SQL DDL + JSON Schema + LossReport (add --allow-lossy if closures exist)
npm run cli -- mint-token --actor=user:ops --roles=ops --ttl-seconds=3600 --attr=region=EU
npm run cli -- revoke-token <tokenId> <reason>
VISRA_CONTRACT_MODULE=<file> npm start      # HTTP API server (--role=server, fail-closed env + contract check)
VISRA_CONTRACT_MODULE=<file> npm run start:mcp         # Bounded MCP stdio (requires VISRA_MCP_TOKEN)
VISRA_CONTRACT_MODULE=<file> npm run start:reconciler  # Read-only reconciler loop
```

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
| [`SECURITY.md`](SECURITY.md) | Threat model, fail-closed guarantees, taint-gate boundary, and explicit security non-goals |
| [`docs/adr/`](docs/adr/) | Locked Architecture Decision Records (`0001`–`0004`) |
| [`docs/rfc/0001-operational-ontology-hardening-rfc.md`](docs/rfc/0001-operational-ontology-hardening-rfc.md) | Ready-to-post 7-day RFC draft for `gura105/operational-ontology` |
| [`conformance/crash-matrix/`](conformance/crash-matrix/kill-process-and-revocation-matrix.md) | Stress Test #1: Kill-Process & Revocation Race Matrix (`I1`, `I2`, `I5`) |
| [`conformance/auth-leak-oracle/`](conformance/auth-leak-oracle/existence-oracle-and-taint-audit.md) | Stress Test #2: Pre-Pagination Existence-Oracle & Free-Text Taint Audit (`I4`, `I6`) |
| [`conformance/code-to-ir-audit/`](conformance/code-to-ir-audit/ten-action-loss-audit.md) | Stress Test #3: 10-Action Code-to-IR Loss Audit (`I7`, `I8`) |

## License

Licensed under the [Apache License 2.0](LICENSE).
