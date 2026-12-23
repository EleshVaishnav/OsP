# Architecture Specification (Working Name: OsP)

> **Status:** Locked architecture-only baseline (zero code).  
> **Positioning:** *"A Postgres-backed action-ledger and write-fence sidecar for single-effect external mutations—not a Palantir clone, query engine, or read-side inference boundary."*

## 1. High-Level Architectural Layers

One modular TypeScript (Node 24+) artifact running in role modes (`--role=server|mcp|reconciler|cli`) + one Postgres instance, sitting *beside* existing stores and external read/proof tools.

```mermaid
flowchart TD
    subgraph L6["Layer 6 — Thin Consumer Surfaces (No HUD / No BI Suite)"]
        HTTP["Typed REST / Action API"]
        MCP["Bounded MCP Server"]
        CLI["CLI & Operator Reconcile Console"]
    end

    subgraph L1["Layer 1 — Identity, Policy & Trust Boundary (Fail-Closed)"]
        AUTH["Principal Auth & Attenuated Agent Tokens (TTL + Chain)"]
        POL["Embedded SQL-Predicate Compiler (Default-Deny)"]
        TRUST["Field-Level Trust Tags (Structured vs Free-Text Taint)"]
    end

    subgraph L2["Layer 2 — Two-Zone Schema & Contract Registry"]
        STAGE["Staging Zone (Opaque Mutable IDs + Provenance Quotes)"]
        PROD["Production Zone (Strict Typed Tables + Ownership Map)"]
        EXP["Fail-Closed One-Way IR Export + External Verifier Hook"]
    end

    subgraph L3["Layer 3 — Bounded Read & Query Surface"]
        QVAL["AST SQL Validator + Identifier Allowlist + Cursor Cap"]
    end

    subgraph L4["Layer 4 — Action Gate & Write-Fence Engine"]
        GATE["Named Action Gate (Pure Preconditions + Dry-Run Preflight)"]
        TAINT["Action-Side Provenance-Taint Gate"]
        FENCE["Entity Write Fence & Canonical Local Lock Order"]
        JRNL["Postgres Atomic Action Journal & Overlay Store"]
    end

    subgraph L5["Layer 5 — Adapter Boundary & Reconciler"]
        ADPT["Capability-Declared Adapters (Max 1 External Mutation)"]
        REC["Read-Only Reconciler & UNKNOWN_OUTCOME Queue"]
    end

    subgraph EXT["External Ecosystem (NOT Owned / NOT Rebuilt)"]
        DB["Existing Systems of Record (ERP / SaaS / Warehouse / DuckDB)"]
        TRIL["Read & Proof Tools (gogoymh Trilogy / External Verifiers)"]
        ORCH["Multi-System Orchestrators (e.g., Windmill)"]
    end

    HTTP --> AUTH
    MCP --> AUTH
    CLI --> AUTH
    AUTH --> POL
    POL --> QVAL
    POL --> GATE
    TRUST --> TAINT
    TAINT --> GATE
    STAGE -.->|"Human / Rule Promotion"| PROD
    PROD --> QVAL
    PROD --> GATE
    PROD --> EXP
    EXP -.->|"Verify"| TRIL
    TRIL -.->|"Extracted Candidates"| STAGE
    QVAL -->|"Zero-Copy Bounded Read"| DB
    QVAL -->|"Overlay Read"| JRNL
    GATE --> FENCE
    FENCE --> JRNL
    JRNL -->|"Pre-Dispatch TTL Check"| ADPT
    ADPT --> DB
    REC -->|"Read-Only Probe"| DB
    REC --> JRNL
    ORCH -.->|"Composes Single-Effect Actions"| HTTP
```

### Action Ledger State Machine

```mermaid
stateDiagram-v2
    [*] --> REJECTED : Schema / Auth / Taint / Precondition / Dry-Run Fail
    [*] --> PENDING : Atomic Postgres Commit (Fence + Journal + Local Intent)

    PENDING --> ABORTED_EXPIRED : Token TTL Expired or Revoked Pre-Dispatch
    PENDING --> APPLIED : External Ack + Local Overlay Commit + Audit
    PENDING --> ROLLED_BACK : Explicit Remote Refusal (No Side Effect)
    PENDING --> RETRYING : Tier == idempotent AND Transient Failure
    PENDING --> RECONCILING : Tier == reconcilable_read_after_write AND Timeout
    PENDING --> UNKNOWN_OUTCOME : Tier == human_gated_non_idempotent AND Timeout

    RETRYING --> APPLIED : Ack (Same Idempotency Key)
    RETRYING --> ABORTED_EXPIRED : Token Expired Before Retry (Re-Auth Required)
    RETRYING --> UNKNOWN_OUTCOME : Retry Budget Exhausted

    RECONCILING --> APPLIED : Read-Only Probe Confirms Correlation Token Present
    RECONCILING --> ROLLED_BACK : Read-Only Probe Confirms Absent + Safe Window
    RECONCILING --> UNKNOWN_OUTCOME : Ambiguous / Overwritten / Probe Failed

    UNKNOWN_OUTCOME --> APPLIED : Operator Confirms Applied (Evidence Audited)
    UNKNOWN_OUTCOME --> ROLLED_BACK : Operator Confirms Absent (Evidence Audited)
    UNKNOWN_OUTCOME --> DRIFT_CONFLICT : Out-of-Band External Edit Detected

    ABORTED_EXPIRED --> [*]
    REJECTED --> [*]
    APPLIED --> [*]
    ROLLED_BACK --> [*]
    DRIFT_CONFLICT --> [*]
```

## 2. Core Invariants (`I1`–`I8`)

- **`I1` Journal-First Atomic Transition:** Persist `(action_id, idempotency_key, caller_chain, token_expiry, dry_run_plan, entity_fence)` in Postgres *before* any external call.
- **`I2` Adapter Capability Honesty:** Declare `idempotent`, `reconcilable_read_after_write` (requires a persisted opaque correlation token on the target record), or `human_gated_non_idempotent`.
- **`I3` Single-Effect Ceiling:** At most **1** external mutation per action unless the target natively guarantees multi-op atomicity.
- **`I4` Fail-Closed & Existence-Safe Authorization:** Missing identity/role/policy denies. Pre-pagination SQL pushdown hides `pending_lock` existence from unauthorized callers.
- **`I5` Pre-Dispatch Temporal Validity & Read-Only Reconciliation:** Re-check TTL/revocation immediately before dispatch and every retry; reconciler uses a separate read-only credential.
- **`I6` Field-Level Trust Gate for Agent Writes:** `free_text_untrusted` columns (even inside ERP tables) taint dependent actions; high-impact writes require deterministic typed checks or human diff approval.
- **`I7` Two-Zone Schema Discipline:** Staging zone holds opaque mutable IDs + provenance quotes (zero FKs/actions). Production zone enforces strict relational typing (`UNIQUE`/`FK`/`NOT NULL`).
- **`I8` Zero Unverified Loss & Zero Silent No-Ops:** Unimplemented effects never return `success`. Build-time TS → IR export fails closed on unrepresentable types; imperative closures carry `opaque_unverified_rule` and require audit-logged `--allow-lossy`.

## 3. Collapsed Day-1 Repository Layout

1 compact TypeScript package, 1 entrypoint (`--role=server|mcp|reconciler|cli`), lint-enforced acyclic `src/` modules (`contract/`, `policy/`, `taint/`, `staging/`, `query/`, `ledger/`, `adapters/`, `export/`). Extract `contract/` to a separate workspace package only when an external repo consumes it.

See [`docs/adr/`](docs/adr/) for locked decisions `0001`–`0004` and [`conformance/`](conformance/) for the 3 mandatory pre-code stress tests.
