/**
 * Visra Layer 4 / Layer 1 — Action-side field-level & execution-envelope taint gate (src/taint).
 * Enforces I6 (arXiv:2601.11893): untrusted free text (even inside ERP SQL columns)
 * cannot trigger high-impact automated writes without deterministic clearance or human diff approval.
 */

import {
  err,
  ok,
  type ActionTypeDef,
  type JsonValue,
  type ObjectTypeDef,
  type Result,
  type TaintResolution,
} from '../contract/index.js';

export interface ExecutionEnvelope {
  /** True if this caller/session read any UNTRUSTED_FREE_TEXT column prior to invoking execute. */
  readonly touchedUntrustedFreeText: boolean;
  /** True if this caller/session read external web/document/RAG content prior to invoking execute. */
  readonly touchedExternalDocs: boolean;
  /** True if caller is an LLM/autonomous agent (false for pure deterministic cron/service). */
  readonly isAgentCaller: boolean;
  /** Specific field names / document URIs that tainted the envelope (for audit). */
  readonly taintSources: readonly string[];
}

export interface HumanApprovalGrant {
  readonly approverActorId: string;
  readonly approvedPlanHash: string;
  readonly approvedAtIso: string;
  readonly expiresAtIso: string;
}

/**
 * Checks whether any parameter or referenced object property passed into an action
 * carries UNTRUSTED_FREE_TEXT trust classification (sticky per column — fixes T1–T3).
 */
export function detectUntrustedFieldsUsed(
  objectDef: ObjectTypeDef,
  actionDef: ActionTypeDef,
  params: Readonly<Record<string, JsonValue>>,
  envelope: ExecutionEnvelope,
): readonly string[] {
  const reasons: string[] = [...envelope.taintSources];
  if (envelope.touchedUntrustedFreeText) {
    reasons.push('envelope:touchedUntrustedFreeText');
  }
  if (envelope.touchedExternalDocs) {
    reasons.push('envelope:touchedExternalDocs');
  }
  for (const [paramName, paramDef] of Object.entries(actionDef.params)) {
    if (paramDef.trust === 'UNTRUSTED_FREE_TEXT' && params[paramName] !== undefined) {
      reasons.push(`param:${paramName}`);
    }
  }
  // If an agent session reads any free-text field on the object type, record it as a potential taint source.
  if (envelope.isAgentCaller) {
    const hasFreeText = Object.values(objectDef.fields).some(
      (f) => f.trust === 'UNTRUSTED_FREE_TEXT',
    );
    if (hasFreeText && envelope.taintSources.length > 0) {
      reasons.push(`agent_object_free_text:${objectDef.typeName}`);
    }
  }
  return Array.from(new Set(reasons));
}

/**
 * Enforces T1–T7 from conformance/auth-leak-oracle/existence-oracle-and-taint-audit.md.
 * Taint lives on BOTH fields and the execution envelope (solves T4 structured-field indirection).
 */
export function evaluateTaintGate(args: {
  readonly objectDef: ObjectTypeDef;
  readonly actionDef: ActionTypeDef;
  readonly targetRow: Readonly<Record<string, JsonValue>>;
  readonly params: Readonly<Record<string, JsonValue>>;
  readonly envelope: ExecutionEnvelope;
  readonly planHash: string;
  readonly nowIso: string;
  readonly humanApproval?: HumanApprovalGrant;
}): Result<TaintResolution> {
  const taintReasons = detectUntrustedFieldsUsed(
    args.objectDef,
    args.actionDef,
    args.params,
    args.envelope,
  );

  const isTainted = taintReasons.length > 0;
  if (!isTainted) {
    return ok('clean');
  }

  // Low-impact actions may proceed automatically if no external high-impact mutation occurs.
  if (args.actionDef.impact === 'low' && args.actionDef.adapterTier === 'local_only') {
    return ok('clean');
  }

  // High-impact tainted call: check independent human approval bound to exact planHash (T6 / T7).
  if (args.humanApproval) {
    const nowMs = Date.parse(args.nowIso);
    const expMs = Date.parse(args.humanApproval.expiresAtIso);
    if (Number.isNaN(nowMs) || Number.isNaN(expMs) || expMs <= nowMs) {
      return err('TOKEN_EXPIRED', 'Human approval grant has expired');
    }
    if (args.humanApproval.approvedPlanHash !== args.planHash) {
      return err(
        'APPROVAL_PLAN_MISMATCH',
        'Dry-run planHash does not match approved diff (re-approval required)',
      );
    }
    if (!args.humanApproval.approverActorId.trim()) {
      return err('INVALID_OPERATOR_EVIDENCE', 'Human approval requires non-empty approverActorId');
    }
    return ok('tainted_human_approved');
  }

  // Otherwise check independent deterministic predicate over TRUSTED_STRUCTURED fields ONLY (T4 / T5).
  if (args.actionDef.deterministicClearance) {
    const trustedOnly: Record<string, JsonValue> = {};
    for (const [fieldName, fieldDef] of Object.entries(args.objectDef.fields)) {
      if (fieldDef.trust === 'TRUSTED_STRUCTURED' && args.targetRow[fieldName] !== undefined) {
        trustedOnly[fieldName] = args.targetRow[fieldName];
      }
    }
    if (args.actionDef.deterministicClearance(trustedOnly)) {
      return ok('tainted_deterministic_override');
    }
  }

  return err(
    'HUMAN_APPROVAL_REQUIRED',
    `Action "${args.actionDef.actionName}" is tainted (${taintReasons.join(', ')}) and requires human diff approval or deterministic structured clearance`,
  );
}
