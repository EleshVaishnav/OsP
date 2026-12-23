# ADR-0003: Contract Format = Single-Source TS → Deterministic One-Way IR Export

- **Status:** Locked (2026-12-23)
- **Context:** Evaluated (a) pure code-first TS closures, (b) pure neutral JSON Schema / SQL DDL IR, and (c) dual-authored split IR + TS, and (d) single-source TS with deterministic one-way IR generation.
- **Decision:** Author all contracts once in **typed TypeScript** (structure as data, imperative preconditions as pure functions). Emit **SQL DDL + JSON Schema + `LossReport` deterministically one-way at build time** for external verification (e.g., `gogoymh/meta-ontology-lean`).
- **Two Mandatory CI Guards (anti-`ohi` 66/176 silent-loss rule):**
  1. **Hard Structural Partition:** Structural invariants, FKs, nullability, ownership declarations (`source_backed` / `ontology_owned` / `derived`), and field-level taint tags (`free_text_untrusted` vs structured/enum) **may NOT live inside TS closures**—only genuinely imperative business predicates may.
  2. **Fail-Closed Emitter + Honest Ratio:** Unrepresentable structural types fail the build (no silent widening). Every exported action reports its verified-vs-opaque rule ratio, tags imperative closures `opaque_unverified_rule`, and requires explicit audit-logged `--allow-lossy` to export any action containing opaque closures.
- **Rejected:**
  - *Pure Neutral IR:* Mutates into an untestable YAML/JSON rule engine (`gura105` FAQ warning) or tempts `eval`/`exec()`.
  - *Dual-authored Split IR + TS:* Dual-source-of-truth drift on every field rename or promotion.
- **Residual Cost:** External formal verifiers prove structure/FKs/ownership/constraints—never arbitrary TS closure semantics.
- **Flip Triggers:** Non-TS runtimes become contract authors (→ neutral IR-first), **OR** formal proofs of preconditions become mandatory (→ small total, non-Turing predicate IR—never `exec()`).
