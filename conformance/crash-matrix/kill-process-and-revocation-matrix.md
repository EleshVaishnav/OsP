# Conformance Stress Test #1: Kill-Process & Revocation Race Matrix (`I1`, `I2`, `I5`)

> **Pass Bar:** **Zero** ambiguous cells may claim automatic recovery without verifiable remote evidence. Every unresolvable ambiguity **must** terminate in `UNKNOWN_OUTCOME` (fence held, operator escalation queued) or `DRIFT_CONFLICT`.  
> **Scope:** Single external mutation per action (`I3`). Multi-external-op actions are rejected at contract validation time.

## 1. Failure & Crash Truth Table (By Adapter Write Tier)

| # | Fault Point | Adapter Tier | Remote State | Local Postgres State | Required Transition | Fence Action | Auto-Retry Allowed? |
|---|---|---|---|---|---|---|---|
| **C1** | Crash *before* `PENDING` tx commit | Any | Untouched | Rolled back (no row) | *(No action admitted)* | Released | Caller must submit fresh request |
| **C2** | Crash *after* `PENDING` commit, *before* HTTP dispatch begins | Any | Untouched | `PENDING` row persisted | Reconciler checks `dispatched_at IS NULL` + TTL | Held until worker picks up or expires → `ABORTED_EXPIRED` | Only if `dispatched_at IS NULL` **and** token still valid |
| **C3** | Token expires or is revoked *after* `PENDING` commit, *before* dispatch | Any | Untouched | `PENDING` row persisted | `ABORTED_EXPIRED` (audited with revocation timestamp) | Released | **No** (requires fresh principal auth) |
| **C4** | Network timeout *after* request left socket, **remote DID NOT apply** | `idempotent` | Untouched | `PENDING` | `RETRYING` (same `idempotency_key`; re-check TTL first!) | Held | **Yes**, bounded backoff; if TTL expires → `ABORTED_EXPIRED` (safe: remote saw nothing) |
| **C5** | Network timeout *after* request left socket, **remote DID apply** | `idempotent` | Applied once | `PENDING` | `RETRYING` (same `idempotency_key`) → remote replays ack → `APPLIED` | Released on `APPLIED` | **Yes** (key deduplicates remote mutation) |
| **C6** | Retry budget exhausted on ambiguous timeout | `idempotent` | Unknown | `RETRYING` | `UNKNOWN_OUTCOME` (operator queue) | **Held** | **No** |
| **C7** | Network timeout *after* dispatch; remote has persisted `correlation_id` | `reconcilable_read_after_write` | Applied **with** `correlation_id` | `PENDING` → `RECONCILING` | Read-only probe finds exact `correlation_id` → `APPLIED` | Released on `APPLIED` | **No** blind retry (ack resolved via readback) |
| **C8** | Network timeout *after* dispatch; probe finds **different** `correlation_id` (concurrent external write!) | `reconcilable_read_after_write` | Overwritten by external actor | `PENDING` → `RECONCILING` | `DRIFT_CONFLICT` (cannot prove whether ours applied before overwrite!) | **Held** until operator resolution | **No** |
| **C9** | Network timeout *after* dispatch; probe finds **previous** value / no `correlation_id`, *and* remote offers monotonic version or request-window finality | `reconcilable_read_after_write` | Definitely untouched | `PENDING` → `RECONCILING` | `ROLLED_BACK` (audited with probe snapshot) | Released | **No** automatic re-dispatch without new attempt |
| **C10** | Network timeout *after* dispatch; probe errors or lacks version finality ("might still be in flight") | `reconcilable_read_after_write` | Unknown / in-flight | `PENDING` → `RECONCILING` | `UNKNOWN_OUTCOME` | **Held** | **No** |
| **C11** | Network timeout *after* dispatch (no remote idempotency key, no correlation token) | `human_gated_non_idempotent` | Unknown | `PENDING` | `UNKNOWN_OUTCOME` immediately | **Held** | **Never** |
| **C12** | Remote returned explicit `4xx` / domain refusal (guaranteed zero side effect) | Any | Untouched | `PENDING` | `ROLLED_BACK` (audited with remote refusal code) | Released | **No** |
| **C13** | Crash *after* remote `200 OK` ack, *before* local `APPLIED` commit | Any | Applied | `PENDING` (`dispatched_at` set, no `APPLIED`) | On restart: reconciler runs **C4/C5** (`idempotent`), **C7–C10** (`reconcilable`), or **C11** (`human_gated`) using **read-only** reconciler credential | **Held** until resolved | Never auto-mutate during recovery |
| **C14** | Out-of-band ERP edit occurs *between* read precondition check and remote dispatch (adapter supports ETag/CAS) | Any w/ CAS | Modified externally | `PENDING` | Remote returns `412 Precondition Failed` → `DRIFT_CONFLICT` (no side effect) | Released after audit? **Hold** if local overlay conflicted; else `ROLLED_BACK` | **No** |
| **C15** | Out-of-band ERP edit occurs *without* ETag/CAS support | Non-CAS | Silently overwritten or diverged | `APPLIED` or `PENDING` | Undetectable synchronously; flagged on next scheduled checksum/sync as `DRIFT_CONFLICT` *(documented residual limit)* | N/A post-commit | N/A |
| **C16** | Token expires *after* dispatch succeeded, while action is in `RECONCILING` / `UNKNOWN_OUTCOME` | Any | Possibly applied | `PENDING` / `RECONCILING` | Reconciler runs with isolated **read-only** credential solely to inspect status—never re-dispatches mutation | **Held** until resolved | **No** mutation allowed |

## 2. Token-Expiry Timing Check (C4 vs C5 Race Edge Case)

- **Subtle catch:** In **C4/C5**, if an `idempotent` action *already dispatched* before token expiry and then timed out, aborting the retry purely because the token expired leaves the remote side effect unknown!
- **Required rule:** If `dispatched_at IS NOT NULL` and the token expires before retry:
  - Transition to **`UNKNOWN_OUTCOME`** (NOT `ABORTED_EXPIRED`!), because the side effect may already exist remotely.
  - Reserve `ABORTED_EXPIRED` **strictly** for actions where `dispatched_at IS NULL` (guaranteed zero remote call).

## 3. Local Multi-Row Overlay Lock Ordering

- When an action modifies 2+ local `ontology_owned` overlay rows inside Postgres, row/fence locks MUST be acquired in ascending lexicographic order of `(entity_type, entity_id)` inside one transaction.
- **Pass check:** Reversing caller input arrays `[B, A]` vs `[A, B]` yields identical lock-acquisition order → zero local AB-BA deadlocks.

## 4. Liveness SLA Mitigation (Honest Trade-Off)

- `UNKNOWN_OUTCOME` holds the fence indefinitely to uphold safety; **no background timer may auto-release it**.
- Operational escape hatch: operator queue alerts by age SLA; operator attaches external evidence (ticket/ERP screenshot/log hash) to force `APPLIED`, `ROLLED_BACK`, or `DRIFT_CONFLICT`—permanently recorded in the append-only audit log with operator identity.

## 5. Verdict on Paper

- **Status:** **PASS WITH ONE TIGHTENED RULE** (Section 2 above: `dispatched_at IS NOT NULL` + token expiry ⇒ `UNKNOWN_OUTCOME`, never `ABORTED_EXPIRED`).
- **Residual limit (disclosed):** **C15** (no remote CAS/ETag) and **C11** (`human_gated_non_idempotent` hot-entity blocking) cannot be eliminated by software on the sidecar alone.
