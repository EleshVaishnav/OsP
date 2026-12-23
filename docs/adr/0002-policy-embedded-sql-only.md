# ADR-0002: Policy Backend = Embedded Fail-Closed SQL-Predicate Compiler Only (v1)

- **Status:** Locked (2026-12-23)
- **Context:** Evaluated (a) embedded SQL-predicate compiler only, (b) OPA-first required sidecar, and (c) embedded SQL compiler + optional OPA action hook.
- **Decision:** Ship **embedded fail-closed SQL-predicate compiler ONLY** in v1. Zero OPA daemon, zero OPA adapter code, zero remote policy network hop. Keep only a minimal internal fail-closed action-gate interface seam.
- **Rationale:** Guarantees atomic pre-pagination SQL pushdown (eliminating existence-leak oracles and `operational-ontology`'s full-table MCP dumps), enforces one single policy evaluation path across reads/staging/writes (blocking `OpenCTI` `#11320`-class mismatch), avoids dual-engine drift, avoids live OPA bundle-revocation TOCTOU, and eliminates a fail-closed external outage domain.
- **Rejected:**
  - *OPA-first:* Destroys pre-pagination SQL pushdown and reintroduces multi-service ops bloat (`OpenCTI`, `cube-js/cube`).
  - *Optional OPA hook in v1:* Speculative complexity with zero Day-0 safety gain and live policy-bundle TOCTOU.
- **Residual Cost:** Narrower expressiveness than Rego for exotic non-SQL rules; does **not** prevent read-side aggregation inference (`arXiv:2605.05440`).
- **Flip Trigger (→ Version-Pinned OPA Action Check):** A real pilot hits a concrete non-SQL action rule that cannot be expressed locally. When added, restrict strictly to monotonic narrowing (`allow = sql_ok AND opa_ok`), version-pinned bundle hash, audited decision, never touching read pushdown.
