# Conformance Stress Test #3: 10-Action Code-to-IR Loss Audit (`I7`, `I8`, `ADR-0003`)

> **Purpose:** Prove that single-source TypeScript authoring → deterministic one-way IR export (SQL DDL + JSON Schema + `LossReport`, consumed by external verifiers such as `meta-ontology-lean`) **never silently drops or widens rules** (preventing the `ohi` PROV-O audit failure where **66 of 176** rules dropped and only **14** warned, and the **10 of 37** unverified `loss_report` claims found by `meta-ontology-lean` on Ontology Anything).

## 1. Mandatory Structural Partition (`ADR-0003`)

| Rule Category | Allowed Inside TS Closure? | Export Representation | External Verifier Status |
|---|---|---|---|
| PK, `UNIQUE`, `NOT NULL`, enums, regex/bounds | **NO (CI fails)** | Native SQL DDL + JSON Schema constraints | `exportable_checkable` |
| Foreign keys, link cardinalities, ownership (`source_backed` / `ontology_owned` / `derived`) | **NO (CI fails)** | SQL FK DDL + `ownership_map.json` | `exportable_checkable` |
| Field trust tags (`TRUSTED_STRUCTURED` vs `UNTRUSTED_FREE_TEXT`), adapter write tier | **NO (CI fails)** | `taint_manifest.json` + `adapter_tier` enum | `exportable_checkable` |
| Visibility marking columns & role requirements | **NO (CI fails)** | Declarative policy AST in `policy_ir.json` | `exportable_checkable` |
| Imperative cross-field / external-context preconditions | **Yes (pure fn only)** | Hash + signature + `opaque_unverified_rule` tag | **`unverified_opaque`** (requires `--allow-lossy` logged to audit!) |

## 2. Ten-Action Loss Audit Matrix (Realistic Mixed Operations Domain)

*Notation: `S` = structurally exported rules (`DDL`/`JSON Schema`/`IR`), `O` = imperative TS closures tagged `opaque_unverified_rule`.*

| # | Action Name | Domain | Structural Rules Exported (`S`) | Imperative Closures (`O`) | Adapter Tier | `S / (S+O)` Ratio | `--allow-lossy` Needed? | Verified? (Before External Run) |
|---|---|---|---|---|---|---:|---|---|
| **1** | `assignOrderOwner` | Orders (`ontology_owned`) | 6 (PK exists, FK `assignee -> User`, `assignee` owned, `region` marking, taint=`clean`, max-0 ext) | 0 | `local_only` | **6/6 (100%)** | No | `false` *(until external verifier runs)* |
| **2** | `addOrderNote` | Orders (`ontology_owned`) | 5 (PK exists, `note`=`UNTRUSTED_FREE_TEXT`, max len, owned, marking) | 0 | `local_only` | **5/5 (100%)** | No | `false` |
| **3** | `cancelOrder` | Orders (`source_backed`) | 7 (PK, `status` enum, `reason` min len & `UNTRUSTED_FREE_TEXT`, `source_backed`, tier=`reconcilable_read_after_write`, correlation token required, max-1 ext) | 1 (`status !== 'shipped' && !hasDeliveredShipment(links)`) | `reconcilable_read_after_write` | **7/8 (88%)** | **Yes** | `false` |
| **4** | `flagDelayedOrder` | Orders (`ontology_owned`) | 5 (PK, `status` enum, `created_at` trusted, owned, marking) | 1 (`now - created_at > 48h` business-calendar holiday check) | `local_only` | **5/6 (83%)** | **Yes** | `false` |
| **5** | `createSupportTicket` | Recall (`source_backed`) | 8 (Customer FK, Ticket PK pre-supplied, `body`=`UNTRUSTED_FREE_TEXT`, `severity` enum, owned-vs-source split, max-1 ext, tier=`idempotent`) | 1 (dedup heuristic across open tickets in 14d window) | `idempotent` | **8/9 (89%)** | **Yes** | `false` |
| **6** | `escalateAsset` | Energy Ops (`source_backed`) | 6 (Asset PK, `priority` enum, required role, `source_backed`, max-1 ext, tier=`human_gated_non_idempotent`) | 1 (sensor vibration spike threshold across linked readings) | `human_gated_non_idempotent` | **6/7 (86%)** | **Yes** | `false` |
| **7** | `allocateHospitalBed` | Hospital (`ontology_owned`) | 7 (Bed FK, Nurse FK, `status` enum, `provisional` owned, marking, unique active lock, local lock order) | 2 (nurse shift-hour fatigue limit; acuity-ratio match) | `local_only` | **7/9 (78%)** | **Yes** | `false` |
| **8** | `openInvestigationCase` | Finance/AML (`ontology_owned`) | 7 (Account FK, evidence link non-empty, `classification` marking, taint=`human_diff_required`, owned, max-0 ext, case status enum) | 1 (minimum shared-recipient transfer threshold across window) | `local_only` | **7/8 (88%)** | **Yes** | `false` |
| **9** | `issueVendorRefund` | Finance (`source_backed`) | 8 (Vendor FK, `amount > 0` integer minor units, currency enum, `Vendor.name`=`UNTRUSTED_FREE_TEXT`, human approval token required, `source_backed`, max-1 ext, tier=`human_gated_non_idempotent`) | 1 (monthly vendor refund cap across ledger) | `human_gated_non_idempotent` | **8/9 (89%)** | **Yes** | `false` |
| **10** | `promoteStagingCandidate` | Zone 1 → Zone 2 (`local`) | 7 (Staging ID exists, provenance quote non-empty, target type exists in Zone 2, zero silent column drops, `UNIQUE`/`FK` satisfied, human actor required, audit record) | 0 | `local_only` | **7/7 (100%)** | No | `false` |

### Portfolio Summary Across All 10 Actions
- **Total structural rules exported losslessly:** **66 / 74 (89%)**
- **Total imperative closures explicitly tagged `opaque_unverified_rule`:** **8 / 74 (11%)**
- **Silently dropped rules:** **0** *(hard CI failure if any unrepresentable structural type appears)*
- **Rules falsely labeled `verified: true` prior to external verifier sign-off:** **0**

## 3. Forced Negative CI Cases (Emitter MUST Fail Build)

1. **Disguised FK inside closure:** Author omits FK declaration and writes `if (!store.get('Customer', params.customerId)) reject(...)` inside a TS closure → lint/contract check fails (FKs must be declarative, not closure code).
2. **Unrepresentable type (e.g., JS `BigInt` or custom class property):** Emitter throws `UNREPRESENTABLE_TYPE` and exits non-zero—never widens to `TEXT`/`any` silently.
3. **Hidden `UNTRUSTED_FREE_TEXT` upgrade:** Author attempts to set `trust: 'TRUSTED_STRUCTURED'` on an unconstrained `TEXT` column mapped from Jira/email without an enum/allowlist → CI check flags `UNVERIFIED_TRUST_PROMOTION` requiring explicit signed override in `docs/adr/`.
4. **Silent `--allow-lossy` omission:** Exporting Actions #3–#9 without `--allow-lossy` exits non-zero; passing `--allow-lossy` writes `(exporter_actor, git_sha, opaque_count, action_ids, timestamp)` to audit log.
5. **External verifier mismatch:** If `meta-ontology-lean` flags a discrepancy between the emitted `SQL DDL` / `JSON Schema` and the `LossReport` claim (the exact `10/37` failure class!), the export stays marked `verified: false` and CI fails.

## 4. Verdict on Paper

- **Status:** **PASS** — 89% of rules are structurally exportable & externally checkable, the remaining 11% are transparently quantified (zero fake `verified: true` labels), and **Actions #1, #2, and #10** achieve 100% structural coverage.
- **Note discovered by this audit:** Notice **Actions #3–#9** carry `source_backed` or window-based rules (`hasDeliveredShipment`, `monthly refund cap`, `shift-hour limit`). A future ADR can optionally add a small total **comparison DSL** (`count(links) == 0`, `sum(col) <= limit`) *only if* real adopters need formal proofs on those 8 closures—never before (`ADR-0003` flip trigger).
