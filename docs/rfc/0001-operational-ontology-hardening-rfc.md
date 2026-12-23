# RFC-0001: Hardening Operational Ontology for Multi-Writer & Agentic Write Safety

> **Target Repo:** `https://github.com/gura105/operational-ontology` (Issue / Discussion — **NO code PR attached**)  
> **Time-box:** **7 calendar days** from posting.  
> **Exit Criteria (Flip to Standalone Repo):** (a) explicit "out of scope" reply, (b) decision to keep the reference strictly SQLite + sync single-writer, or (c) no scope alignment by Day 7.

---

## Summary

`operational-ontology` is the clearest, most honest reference implementation of the Operational Ontology pattern on GitHub—especially its four declared properties, dry-run edit validation, authority-line checks (`UNDECLARED_SOURCE_WRITE`, `MISDECLARED_WRITEBACK`, `MIXED_AUTHORITY`), and overlay preservation across re-indexing.

Your [`docs/IMPLEMENTATION.md`](https://github.com/gura105/operational-ontology/blob/main/docs/IMPLEMENTATION.md) explicitly documents five runtime boundaries where the single-writer SQLite educational reference stops short of multi-writer production use. This RFC asks **one scoped question**:

> **Do you want an optional hardened profile / Postgres-backed package in-repo (or companion spec), or should `operational-ontology` stay strictly minimal SQLite + synchronous single-writer while production hardening lives in a separate repo sharing the same contract vocabulary?**

---

## The 5 Documented Gaps This RFC Addresses

Each item comes straight from `docs/IMPLEMENTATION.md` (plus verified multi-agent security literature):

1. **Dual-write crash hole & missing idempotency:** Write-back currently runs before the local SQLite commit and audit entry; a crash between external commit and local commit loses both. No idempotency keys or pending-invocation journal exist.
   - *Proposal:* Journal-first atomic `PENDING` commit (with entity write fence + `idempotency_key`) *before* dispatch, paired with **capability-declared adapter write tiers**:
     - `idempotent` (native remote key, bounded retry),
     - `reconcilable_read_after_write` (requires a persisted opaque correlation token on the target record—plain field equality is unsafe under concurrent edits),
     - `human_gated_non_idempotent` (ambiguous timeout enters `UNKNOWN_OUTCOME` queue; never auto-retried).
   - Cap actions at **max 1 external mutation** unless the target natively guarantees multi-op atomicity.
2. **Synchronous single-writer assumption:** No optimistic concurrency control (OCC) or multi-writer serialization across concurrent humans/agents.
   - *Proposal:* Per-`entity_id` write fence in Postgres with canonical lexicographic `(entity_type, entity_id)` locking on multi-row local overlays, exposing last committed state + visibility-scoped `pending_lock` hints.
3. **Fail-open visibility & self-declared actor:** Default visibility is open to all; `OO_AGENT=<name>` is self-declared; audit reads are unscoped.
   - *Proposal:* Default-deny RBAC/ABAC/marking predicate compilation into SQL *before* pagination (zero existence leaks for hidden or write-fenced rows), pre-dispatch token TTL/revocation re-checks, and a separate **read-only** credential for reconciliation (`arXiv:2605.05440`).
4. **Unbounded MCP read surface:** `search_<type>({})` takes no filter clauses and transfers all visible objects to the client for local JS filtering.
   - *Proposal:* Bounded, cursor-paginated, allowlisted filter pushdown on `search_<type>` with mandatory result caps (keeping zero raw SQL/code strings from the client).
5. **Action-side prompt-injection / taint boundary & export honesty:**
   - *Proposal:* Field-level trust tags distinguishing typed/enum fields from `free_text_untrusted` columns (even inside ERP tables—e.g., ticket bodies or vendor notes) so untrusted content cannot silently trigger high-impact writes without deterministic validation or human diff approval (`arXiv:2601.11893`).
   - Deterministic one-way TS → SQL DDL/JSON Schema export flagging imperative closures as `opaque_unverified_rule` (external verification compatible with tools like `meta-ontology-lean`).

## Explicitly Out of Scope

- Replacing the clean SQLite learning demo in this repo.
- Warehouse federation, distributed cross-system 2PC/sagas, UI/app builders, BI dashboards, multimodal extraction, or claiming to solve read-side aggregation inference (`arXiv:2605.05440`).

## Unresolvable Trade-Offs (Up Front)

1. **Liveness vs. safety under `UNKNOWN_OUTCOME`:** Indefinite write fences stall hot entities; auto-expiring them risks duplicate side effects; direct out-of-band ERP edits bypass fences entirely.
2. **Single-effect honesty vs. multi-system flows:** Multi-ERP sagas belong in external orchestrators (e.g., Windmill), not hidden inside an ontology runtime.
3. **Code vs. real-world entropy:** No runtime replaces domain stewardship or task-based evaluation.

## Options for Maintainer Feedback

- **Option A (Keep reference minimal — totally valid!):** Close as out-of-scope for this repo; confirm we can build a separate MIT/Apache-2.0 Postgres sidecar referencing your 4-property definition and keeping `contract` terminology aligned.
- **Option B (Shared conformance spec only):** Accept only the language-neutral crash/capability-tier truth tables as a companion doc/RFC while keeping the TS+SQLite code untouched.
- **Option C (In-repo hardened adapter/profile):** Accept staged design RFCs for Postgres + fail-closed auth + bounded MCP filters behind an optional profile in this repo.
