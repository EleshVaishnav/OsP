# ADR-0001: Core Runtime = TypeScript (Node 24+)

- **Status:** Locked (2026-12-23)
- **Context:** Evaluated TypeScript (Node 24+), Pure Rust, Hybrid (Rust core + TS bindings), and Python against verified OSS Palantir failures (`evidence_dossier.md`).
- **Decision:** Single **TypeScript / Node 24+** runtime end-to-end. No FFI/WASM boundary, no dual toolchain, no embedded scripting engine.
- **Rationale:** Every high-severity defect found in the audit (`gura105/operational-ontology` dual-write crash hole, `cloudbadal007/foundry-ontology-open` auto-commit/fail-open RBAC/fake `delete_link`, `pkupt/Ontic` `V1` `exec()` & `V2`/`V6` f-string SQLi, `OpenCTI` `#11320`/`#17437`) is a **protocol, schema, or state-machine defect**, not a CPU bottleneck. TS aligns directly with `gura105/operational-ontology` and MCP SDKs while letting preconditions remain typed, reviewable, `exec()`-free functions.
- **Rejected:**
  - *Python:* Weak static safety for I1–I8 state machines; keep Python external via `gogoymh/auto-ontology-mcp`.
  - *Pure Rust:* Slower iteration + forces an embedded scripting engine for dynamic user preconditions (recreating `Ontic` `V1`); keep Rust external via `gogoymh/ontology-anything`.
  - *Hybrid Rust + TS:* Dual CI/ABI/serialization skew and glue-code tax for an I/O-bound Postgres + ERP ledger.
- **Residual Cost:** Runtime type erasure, IEEE-754/`Date` JSON coercion hazards (guard with strict JSON round-trip validation), event-loop sensitivity on heavy parsing, and stricter lockfile/supply-chain hygiene.
- **Flip Trigger (→ Rust):** Conformance fuzzing reveals recurring runtime type-erasure bypasses, **OR** a target environment requires a single static binary / memory ceiling Node cannot satisfy.
