# Security Model & Threat Boundary

> **Rule:** Fail closed everywhere. Never claim a guarantee the architecture does not enforce.

## 1. Guarantees Actually Enforced

- **Fail-closed principal & role enforcement (`I4`):** Missing principal identity, expired/revoked delegated token, missing policy, or missing role **always deny**. Zero self-declared actors (`OO_AGENT=<name>` is rejected outside local unit tests).
- **Pre-pagination visibility pushdown (`I4`):** Visibility predicates compile into SQL *before* `LIMIT`, `OFFSET`, cursors, and aggregates. Unauthorized callers receive identical shapes/codes whether a record is hidden, write-fenced (`pending_lock`), or absent.
- **No dynamic code execution (`exec`):** Core runtime forbids `exec()`, `eval()`, `new Function()`, and arbitrary in-process Python/JS user scripting (preventing the `pkupt/Ontic` `V1` RCE class).
- **Parameterized & allowlisted SQL only:** Zero f-string/template-literal concatenation of identifiers or values (preventing the `Ontic` `V2`/`V6` SQL-injection class).
- **Pre-dispatch token TTL & revocation check (`I5`):** Delegated agent tokens are verified immediately before external dispatch and before every retry. Post-dispatch reconciliation uses a separate **read-only** credential incapable of mutating remote state (`arXiv:2605.05440`).
- **Action-side field-level taint gate (`I6`):** Actions triggered or parameterized by LLM-retrieved content or `free_text_untrusted` columns—even inside otherwise "trusted" ERP databases (e.g., Jira descriptions, vendor names, support notes)—cannot execute high-impact writes without deterministic validation on typed non-free-text fields or explicit human diff approval (`arXiv:2601.11893`).
- **Hard fail-closed defaults on startup:** No silent fallback to default secrets (`dev-secret-*`) or weak admin passwords (`admin/admin123`); startup aborts in non-local modes if required secrets or TLS proxy flags are missing.

## 2. Explicit Security Non-Goals (Do NOT Rely on Visra For These)

1. **Read-side aggregation-inference secrecy (`arXiv:2605.05440`):** Row/query caps are DoS brakes only. They do **not** prevent differencing probes, cohort intersections, or cross-agent secret reconstruction.
2. **Adaptive contextual redaction (`AAC`, `arXiv:2510.11108`):** Visra enforces binary row/field/action gates, not LLM-based summarization/paraphrasing redaction.
3. **Full-graph information-flow tracking on arbitrary reads (`SEAgent`, `arXiv:2601.11893`):** Taint gating applies only at the *write-action* boundary.
4. **Defense against direct out-of-band ERP writes:** Humans or legacy connectors with direct credentials to the source ERP can bypass the sidecar's write fence.
5. **Network perimeter / rate limiting / TLS termination:** Deploy behind a hardened reverse proxy in production; Visra expects upstream TLS termination and identity attestation.
6. **Hardware/compliance certifications:** Self-hosting Visra does not grant FedRAMP High, IL5/IL6, HIPAA, or SOC 2 compliance.
