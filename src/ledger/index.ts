/**
 * Visra Layer 4 — Atomic Action Ledger & Write-Fence Engine (src/ledger).
 * Enforces I1 (journal-first before external dispatch), I2 (tier honesty),
 * I3 (single external mutation + entity write fence), I4 (fail-closed + existence-safe),
 * I5 (pre-dispatch TTL/revocation re-check + read-only reconciler).
 *
 * Implements the tightened C1–C16 matrix from:
 * conformance/crash-matrix/kill-process-and-revocation-matrix.md
 */

import { createHash, randomUUID } from 'node:crypto';
import {
  assertStorableJson,
  canonicalJsonStringify,
  canonicalLockKeyOrder,
  err,
  ok,
  type ActionTypeDef,
  type AdapterWriteTier,
  type EntityKey,
  type JsonObject,
  type JsonValue,
  type LedgerState,
  type ObjectTypeDef,
  type ProposedEffect,
  type Result,
  type TaintResolution,
} from '../contract/index.js';
import {
  evaluateActionRoles,
  evaluatePredicateOnRow,
  verifyTokenForDispatch,
  type DelegatedToken,
  type RevocationLookup,
  type VisibilityPolicyRegistry,
} from '../policy/index.js';
import {
  evaluateTaintGate,
  type ExecutionEnvelope,
  type HumanApprovalGrant,
} from '../taint/index.js';
import {
  extractTargetFieldChanges,
  validateAdapterRegistration,
  validatePlanEffects,
  type AdapterSpec,
  type ExternalMutationEffect,
} from '../adapters/index.js';

export interface JournalRecord {
  readonly actionId: string;
  readonly actionType: string;
  readonly idempotencyKey: string;
  readonly entityType: string;
  readonly entityId: string;
  state: LedgerState;
  readonly adapterTier: AdapterWriteTier;
  readonly correlationId: string;
  readonly actorId: string;
  readonly callerChain: readonly string[];
  readonly token: DelegatedToken;
  dispatchedAtIso?: string;
  retryCount: number;
  readonly maxRetries: number;
  readonly taintStatus: TaintResolution;
  readonly planHash: string;
  readonly localOverlays: readonly Extract<ProposedEffect, { kind: 'modify_overlay' }>[];
  readonly externalOp?: ExternalMutationEffect;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  lastErrorCode?: string;
  lastErrorDetail?: string;
  readonly createdAtIso: string;
  updatedAtIso: string;
}

export interface AuditRecord {
  readonly auditId: string;
  readonly actionId?: string;
  readonly eventType: string;
  readonly actionType: string;
  readonly entityType?: string;
  readonly entityId?: string;
  readonly actorId: string;
  readonly callerChain: readonly string[];
  readonly outcomeState: LedgerState;
  readonly errorCode?: string;
  readonly detail: JsonObject;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly recordedAtIso: string;
}

export interface FenceRecord {
  readonly entityType: string;
  readonly entityId: string;
  readonly actionId: string;
  lockState: LedgerState;
  readonly acquiredAtIso: string;
}

export interface ActionExecutionRequest {
  readonly actionName: string;
  readonly idempotencyKey: string;
  readonly params: Readonly<Record<string, unknown>>;
  readonly token?: DelegatedToken;
  readonly envelope: ExecutionEnvelope;
  readonly humanApproval?: HumanApprovalGrant;
  readonly expectedRemoteVersion?: string;
  readonly zone?: 'staging' | 'production';
}

export interface ActionExecutionOutcome {
  readonly actionId: string;
  readonly state: LedgerState;
  readonly taintStatus: TaintResolution;
  readonly planHash: string;
  readonly lockOrderAcquired: readonly EntityKey[];
}

export interface SourceRowReader {
  getRow(entityType: string, entityId: string): Promise<Readonly<Record<string, JsonValue>> | undefined>;
}

/**
 * Minimal clock/ID hook for deterministic crash & TTL tests.
 */
export interface LedgerDeps {
  readonly objectTypes: ReadonlyMap<string, ObjectTypeDef>;
  readonly actionTypes: ReadonlyMap<string, ActionTypeDef>;
  readonly adapters: ReadonlyMap<string, AdapterSpec>;
  readonly policies: VisibilityPolicyRegistry;
  readonly revocation: RevocationLookup;
  readonly sourceReader: SourceRowReader;
  readonly nowIso?: () => string;
  /** Optional fault-injection hook solely for conformance/crash-matrix testing. */
  readonly faultHook?: (point: 'after_pending_commit' | 'after_external_ack') => void;
}

export function computePlanHash(
  actionName: string,
  targetType: string,
  targetId: string,
  localOverlays: readonly ProposedEffect[],
  externalOp: ProposedEffect | undefined,
): string {
  const payload = canonicalJsonStringify({
    actionName,
    targetType,
    targetId,
    localOverlays: localOverlays as unknown as JsonValue,
    externalOp: (externalOp ?? null) as unknown as JsonValue,
  });
  return createHash('sha256').update(payload).digest('hex');
}

function buildOverlayMap(
  overlays: readonly Extract<ProposedEffect, { kind: 'modify_overlay' }>[],
): Map<string, Record<string, JsonValue>> {
  const out = new Map<string, Record<string, JsonValue>>();
  for (const ov of overlays) {
    const key = `${ov.entityType}\0${ov.entityId}`;
    const existing = out.get(key) ?? {};
    out.set(key, { ...existing, ...ov.changes });
  }
  return out;
}

/**
 * Authoritative action-ledger engine.
 * Holds journal, entity write fences, ontology-owned overlay, and immutable audit log.
 * In production, mirror mutations commit inside Postgres transactions (migrations/001_visra_core.sql).
 */
export class ActionLedger {
  private readonly journal = new Map<string, JournalRecord>();
  private readonly byIdempotencyKey = new Map<string, string>();
  private readonly fences = new Map<string, FenceRecord>();
  private readonly overlay = new Map<string, Record<string, JsonValue>>();
  private readonly auditLog: AuditRecord[] = [];
  private readonly adapters = new Map<string, AdapterSpec>();
  private readonly deps: LedgerDeps;

  constructor(deps: LedgerDeps) {
    this.deps = deps;
    for (const [name, spec] of deps.adapters.entries()) {
      const checked = validateAdapterRegistration(spec);
      if (!checked.ok) {
        throw new Error(`Adapter registration failed for "${name}": ${checked.error.code}: ${checked.error.message}`);
      }
      this.adapters.set(name, checked.value);
    }
  }

  private now(): string {
    return this.deps.nowIso ? this.deps.nowIso() : new Date().toISOString();
  }

  private fenceKey(entityType: string, entityId: string): string {
    return `${entityType}\0${entityId}`;
  }

  private appendAudit(entry: Omit<AuditRecord, 'auditId' | 'recordedAtIso'>): void {
    this.auditLog.push({
      ...entry,
      auditId: `aud_${randomUUID()}`,
      recordedAtIso: this.now(),
    });
  }

  private extractMarkings(
    objectDef: ObjectTypeDef,
    row: Readonly<Record<string, JsonValue>>,
  ): Record<string, JsonValue> {
    const markings: Record<string, JsonValue> = {};
    for (const mf of objectDef.markingFields) {
      if (row[mf] !== undefined) {
        markings[mf] = row[mf];
      }
    }
    return markings;
  }

  public getOverlay(entityType: string, entityId: string): Readonly<Record<string, JsonValue>> {
    return { ...(this.overlay.get(this.fenceKey(entityType, entityId)) ?? {}) };
  }

  public getJournalRecord(actionId: string): JournalRecord | undefined {
    return this.journal.get(actionId);
  }

  public hasActiveFence(entityType: string, entityId: string): FenceRecord | undefined {
    return this.fences.get(this.fenceKey(entityType, entityId));
  }

  /**
   * Visibility-scoped object read with pending_lock hint (A1 / A2 / A4).
   * Returns undefined identically for hidden or missing entities (zero existence leak).
   */
  public async getVisibleObject(
    entityType: string,
    entityId: string,
    token: DelegatedToken | undefined,
  ): Promise<
    | {
        readonly object: Readonly<Record<string, JsonValue>>;
        readonly pending_lock: boolean;
        readonly lock_state?: LedgerState;
      }
    | undefined
  > {
    if (!token) return undefined;
    const objectDef = this.deps.objectTypes.get(entityType);
    if (!objectDef) return undefined;
    const policy = this.deps.policies.getPolicy(entityType, token);
    if (!policy) return undefined;

    const baseRow = await this.deps.sourceReader.getRow(entityType, entityId);
    if (!baseRow) return undefined;
    const merged: Record<string, JsonValue> = {
      ...baseRow,
      ...this.getOverlay(entityType, entityId),
    };
    if (!evaluatePredicateOnRow(policy, token, merged)) {
      return undefined;
    }
    const activeFence = this.fences.get(this.fenceKey(entityType, entityId));
    if (activeFence) {
      return {
        object: merged,
        pending_lock: true,
        lock_state: activeFence.lockState,
      };
    }
    return { object: merged, pending_lock: false };
  }

  /**
   * Visibility-scoped audit log read (fixes unscoped admin audit view — A7).
   */
  public listVisibleAudit(token: DelegatedToken | undefined): readonly AuditRecord[] {
    if (!token) return [];
    return this.auditLog.filter((entry) => {
      if (!entry.entityType) return false;
      const policy = this.deps.policies.getPolicy(entry.entityType, token);
      return evaluatePredicateOnRow(policy, token, entry.visibilityMarkings);
    });
  }

  /**
   * Visibility-scoped reconciliation queue listing (A7).
   */
  public listVisibleReconcileQueue(token: DelegatedToken | undefined): readonly JournalRecord[] {
    if (!token) return [];
    const results: JournalRecord[] = [];
    for (const rec of this.journal.values()) {
      if (rec.state !== 'UNKNOWN_OUTCOME' && rec.state !== 'DRIFT_CONFLICT' && rec.state !== 'RECONCILING') {
        continue;
      }
      const policy = this.deps.policies.getPolicy(rec.entityType, token);
      if (evaluatePredicateOnRow(policy, token, rec.visibilityMarkings)) {
        results.push(rec);
      }
    }
    return results;
  }

  public async execute(req: ActionExecutionRequest): Promise<Result<ActionExecutionOutcome>> {
    const nowIso = this.now();

    // T8: Zone 1 staging candidates are never actionable (I7).
    if (req.zone === 'staging') {
      return err('STAGING_OBJECT_NOT_ACTIONABLE', 'Actions cannot run on staging zone objects (I7)');
    }

    // Fail-closed token check (I4).
    if (!req.token) {
      return err('UNAUTHORIZED', 'Missing verified principal token (fail-closed)');
    }
    const token = req.token;

    const actionDef = this.deps.actionTypes.get(req.actionName);
    if (!actionDef) {
      this.appendAudit({
        eventType: 'action_rejected',
        actionType: req.actionName,
        actorId: token.actorId,
        callerChain: token.callerChain,
        outcomeState: 'REJECTED',
        errorCode: 'UNKNOWN_ACTION',
        detail: { reason: 'Unknown action name' },
        visibilityMarkings: {},
      });
      return err('UNKNOWN_ACTION', `Unknown action "${req.actionName}"`);
    }

    const objectDef = this.deps.objectTypes.get(actionDef.targetType);
    if (!objectDef) {
      return err('MISSING_POLICY', `Object type "${actionDef.targetType}" not registered`);
    }

    // Idempotent replay check on local journal.
    const existingActionId = this.byIdempotencyKey.get(req.idempotencyKey);
    if (existingActionId) {
      const existing = this.journal.get(existingActionId);
      if (existing) {
        return ok({
          actionId: existing.actionId,
          state: existing.state,
          taintStatus: existing.taintStatus,
          planHash: existing.planHash,
          lockOrderAcquired: [{ entityType: existing.entityType, entityId: existing.entityId }],
        });
      }
    }

    // Validate storable JSON params (ADR-0001).
    let cleanParams: Record<string, JsonValue>;
    try {
      cleanParams = assertStorableJson(req.params) as Record<string, JsonValue>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }

    const targetIdRaw = cleanParams[actionDef.targetParam];
    if (typeof targetIdRaw !== 'string' || !targetIdRaw.trim()) {
      return err('INVALID_PARAMS', `Target param "${actionDef.targetParam}" must be a non-empty string`);
    }
    const targetId = targetIdRaw;

    // Existence-safe visibility check FIRST — never leak role/lock status on hidden rows (A1 / A5).
    const visPolicy = this.deps.policies.getPolicy(objectDef.typeName, token);
    if (!visPolicy) {
      return err('MISSING_POLICY', `No visibility policy registered for "${objectDef.typeName}"`);
    }
    const baseRow = await this.deps.sourceReader.getRow(objectDef.typeName, targetId);
    if (!baseRow) {
      return err('TARGET_NOT_FOUND', `Target "${objectDef.typeName}:${targetId}" not found`);
    }
    const mergedTarget: Record<string, JsonValue> = {
      ...baseRow,
      ...this.getOverlay(objectDef.typeName, targetId),
    };
    if (!evaluatePredicateOnRow(visPolicy, token, mergedTarget)) {
      return err('TARGET_NOT_FOUND', `Target "${objectDef.typeName}:${targetId}" not found`);
    }
    const markings = this.extractMarkings(objectDef, mergedTarget);

    // Role check (authorized callers only reach here — prevents existence oracle via 403!).
    const roleCheck = evaluateActionRoles(token, actionDef.requiredRoles);
    if (!roleCheck.ok) return roleCheck;

    // Pre-journal token TTL & revocation check (C3 / I5).
    const tokenValid = await verifyTokenForDispatch(token, nowIso, this.deps.revocation);
    if (!tokenValid.ok) {
      this.appendAudit({
        eventType: 'action_rejected',
        actionType: actionDef.actionName,
        entityType: objectDef.typeName,
        entityId: targetId,
        actorId: token.actorId,
        callerChain: token.callerChain,
        outcomeState: 'REJECTED',
        errorCode: tokenValid.error.code,
        detail: { message: tokenValid.error.message },
        visibilityMarkings: markings,
      });
      return tokenValid;
    }

    // Fence check (authorized callers get 409 ENTITY_WRITE_FENCED — A6).
    const activeFence = this.fences.get(this.fenceKey(objectDef.typeName, targetId));
    if (activeFence) {
      return err(
        'ENTITY_WRITE_FENCED',
        `Entity "${objectDef.typeName}:${targetId}" is fenced in state ${activeFence.lockState}`,
      );
    }

    // Pure preconditions check.
    for (const pre of actionDef.preconditions) {
      const refusal = pre.evaluate({ target: mergedTarget, params: cleanParams, nowIso });
      if (refusal) {
        this.appendAudit({
          eventType: 'action_rejected',
          actionType: actionDef.actionName,
          entityType: objectDef.typeName,
          entityId: targetId,
          actorId: token.actorId,
          callerChain: token.callerChain,
          outcomeState: 'REJECTED',
          errorCode: refusal.code,
          detail: { preconditionId: pre.id, message: refusal.message },
          visibilityMarkings: markings,
        });
        return err(refusal.code, refusal.message);
      }
    }

    // Plan effects & verify authority line + max-1 external mutation + no fake no-ops (I3 / I8).
    const rawPlan = actionDef.planEffects({ target: mergedTarget, params: cleanParams, nowIso });
    const planCheck = validatePlanEffects(rawPlan, actionDef.adapterTier);
    if (!planCheck.ok) return planCheck;

    const allowedFields = new Set(Object.keys(objectDef.fields));
    const ownershipMap: Record<string, string> = {};
    for (const [k, f] of Object.entries(objectDef.fields)) {
      ownershipMap[k] = f.ownership;
    }

    for (const ov of planCheck.value.localOverlays) {
      const ovType = this.deps.objectTypes.get(ov.entityType);
      if (!ovType) return err('INVALID_PARAMS', `Unknown overlay type "${ov.entityType}"`);
      const ovFields = new Set(Object.keys(ovType.fields));
      const ovOwn: Record<string, string> = {};
      for (const [k, f] of Object.entries(ovType.fields)) ovOwn[k] = f.ownership;
      const checked = extractTargetFieldChanges(ov.changes, ovFields, 'ontology_owned', ovOwn);
      if (!checked.ok) return checked;
    }
    if (planCheck.value.externalOp?.kind === 'modify_source') {
      const checked = extractTargetFieldChanges(
        planCheck.value.externalOp.changes,
        allowedFields,
        'source_backed',
        ownershipMap,
      );
      if (!checked.ok) return checked;
    }

    // Compute canonical dry-run planHash & evaluate field/envelope taint gate (I6 / T1–T7).
    const planHash = computePlanHash(
      actionDef.actionName,
      objectDef.typeName,
      targetId,
      planCheck.value.localOverlays,
      planCheck.value.externalOp,
    );
    const taintResult = evaluateTaintGate({
      objectDef,
      actionDef,
      targetRow: mergedTarget,
      params: cleanParams,
      envelope: req.envelope,
      planHash,
      nowIso,
      ...(req.humanApproval ? { humanApproval: req.humanApproval } : {}),
    });
    if (!taintResult.ok) {
      this.appendAudit({
        eventType: 'action_rejected',
        actionType: actionDef.actionName,
        entityType: objectDef.typeName,
        entityId: targetId,
        actorId: token.actorId,
        callerChain: token.callerChain,
        outcomeState: 'REJECTED',
        errorCode: taintResult.error.code,
        detail: { message: taintResult.error.message, planHash },
        visibilityMarkings: markings,
      });
      return taintResult;
    }

    // Check adapter registration before admitting write.
    let adapter: AdapterSpec | undefined;
    if (actionDef.adapterTier !== 'local_only') {
      adapter = this.adapters.get(actionDef.actionName);
      if (!adapter || adapter.tier !== actionDef.adapterTier) {
        return err(
          'NO_WRITEBACK_ADAPTER',
          `No certified adapter matching tier "${actionDef.adapterTier}" for "${actionDef.actionName}"`,
        );
      }
    }

    // Canonical local lock order across target + any local overlay entities (anti-AB-BA deadlock).
    const lockKeys = canonicalLockKeyOrder([
      { entityType: objectDef.typeName, entityId: targetId },
      ...planCheck.value.localOverlays.map((ov) => ({
        entityType: ov.entityType,
        entityId: ov.entityId,
      })),
    ]);
    for (const key of lockKeys) {
      if (this.fences.has(this.fenceKey(key.entityType, key.entityId))) {
        return err(
          'ENTITY_WRITE_FENCED',
          `Entity "${key.entityType}:${key.entityId}" is currently fenced`,
        );
      }
    }

    // Step 1 (I1): Atomic journal-first PENDING commit + fence acquisition BEFORE any external call.
    const actionId = `act_${randomUUID()}`;
    const correlationId = `cor_${randomUUID()}`;
    const record: JournalRecord = {
      actionId,
      actionType: actionDef.actionName,
      idempotencyKey: req.idempotencyKey,
      entityType: objectDef.typeName,
      entityId: targetId,
      state: 'PENDING',
      adapterTier: actionDef.adapterTier,
      correlationId,
      actorId: token.actorId,
      callerChain: token.callerChain,
      token,
      retryCount: 0,
      maxRetries: actionDef.adapterTier === 'idempotent' ? 3 : 0,
      taintStatus: taintResult.value,
      planHash,
      localOverlays: planCheck.value.localOverlays,
      ...(planCheck.value.externalOp ? { externalOp: planCheck.value.externalOp } : {}),
      visibilityMarkings: markings,
      createdAtIso: nowIso,
      updatedAtIso: nowIso,
    };

    this.journal.set(actionId, record);
    this.byIdempotencyKey.set(req.idempotencyKey, actionId);
    for (const key of lockKeys) {
      this.fences.set(this.fenceKey(key.entityType, key.entityId), {
        entityType: key.entityType,
        entityId: key.entityId,
        actionId,
        lockState: 'PENDING',
        acquiredAtIso: nowIso,
      });
    }

    // Fault injection point (C2): crash after PENDING commit, before dispatch.
    if (this.deps.faultHook) {
      this.deps.faultHook('after_pending_commit');
    }

    // Fast path for local_only ontology-owned mutations.
    if (!record.externalOp || !adapter?.applyExternalMutation) {
      this.commitOverlays(record, lockKeys);
      this.transitionState(record, lockKeys, 'APPLIED', true, 'action_applied');
      return ok({
        actionId,
        state: 'APPLIED',
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    // Step 2 (I5): Re-verify token TTL & revocation IMMEDIATELY before external dispatch (C3).
    const preDispatchCheck = await verifyTokenForDispatch(token, this.now(), this.deps.revocation);
    if (!preDispatchCheck.ok) {
      // Safe to abort because dispatchedAtIso is NOT set (guaranteed zero external call).
      record.lastErrorCode = preDispatchCheck.error.code;
      record.lastErrorDetail = preDispatchCheck.error.message;
      this.transitionState(record, lockKeys, 'ABORTED_EXPIRED', true, 'action_aborted_expired');
      return ok({
        actionId,
        state: 'ABORTED_EXPIRED',
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    // Mark dispatchedAtIso BEFORE calling external socket (tightened C4/C5 rule!).
    record.dispatchedAtIso = this.now();
    const extOutcome = await adapter.applyExternalMutation({
      actionId,
      idempotencyKey: record.idempotencyKey,
      correlationId,
      effect: record.externalOp,
      ...(req.expectedRemoteVersion ? { expectedRemoteVersion: req.expectedRemoteVersion } : {}),
    });

    if (extOutcome.status === 'acked') {
      // Fault injection point (C13): crash after remote 200 OK, before local commit.
      if (this.deps.faultHook) {
        this.deps.faultHook('after_external_ack');
      }
      this.commitOverlays(record, lockKeys);
      this.transitionState(record, lockKeys, 'APPLIED', true, 'action_applied');
      return ok({
        actionId,
        state: 'APPLIED',
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    if (extOutcome.status === 'refused') {
      record.lastErrorCode = extOutcome.code;
      record.lastErrorDetail = extOutcome.message;
      this.transitionState(record, lockKeys, 'ROLLED_BACK', true, 'action_rolled_back');
      return ok({
        actionId,
        state: 'ROLLED_BACK',
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    if (extOutcome.status === 'drift_conflict') {
      record.lastErrorCode = 'DRIFT_CONFLICT';
      record.lastErrorDetail = extOutcome.message;
      this.transitionState(record, lockKeys, 'DRIFT_CONFLICT', false, 'action_drift_conflict');
      return ok({
        actionId,
        state: 'DRIFT_CONFLICT',
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    // Timeout / transient error — branch strictly by declared adapter capability tier (C4–C11).
    if (record.adapterTier === 'human_gated_non_idempotent') {
      record.lastErrorCode = 'TIMEOUT';
      record.lastErrorDetail = extOutcome.message;
      this.transitionState(record, lockKeys, 'UNKNOWN_OUTCOME', false, 'action_unknown_outcome');
      return ok({
        actionId,
        state: 'UNKNOWN_OUTCOME',
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    if (record.adapterTier === 'reconcilable_read_after_write') {
      record.lastErrorCode = 'TIMEOUT';
      record.lastErrorDetail = extOutcome.message;
      this.transitionState(record, lockKeys, 'RECONCILING', false, 'action_reconciling');
      await this.reconcileAction(actionId);
      return ok({
        actionId,
        state: record.state,
        taintStatus: record.taintStatus,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    // Tier === 'idempotent': bounded retry with same key + pre-retry TTL re-check (C4 / C5 / C6).
    this.transitionState(record, lockKeys, 'RETRYING', false, 'action_retrying');
    while (record.retryCount < record.maxRetries) {
      const retryTokenCheck = await verifyTokenForDispatch(token, this.now(), this.deps.revocation);
      if (!retryTokenCheck.ok) {
        // Tightened C4/C5 rule: dispatchedAtIso IS set, so expiry MUST enter UNKNOWN_OUTCOME (not ABORTED_EXPIRED!).
        record.lastErrorCode = retryTokenCheck.error.code;
        record.lastErrorDetail = 'Token expired/revoked after dispatch; routed to UNKNOWN_OUTCOME';
        this.transitionState(record, lockKeys, 'UNKNOWN_OUTCOME', false, 'action_unknown_outcome');
        return ok({
          actionId,
          state: 'UNKNOWN_OUTCOME',
          taintStatus: record.taintStatus,
          planHash,
          lockOrderAcquired: lockKeys,
        });
      }
      record.retryCount += 1;
      const retryOutcome = await adapter.applyExternalMutation({
        actionId,
        idempotencyKey: record.idempotencyKey,
        correlationId,
        effect: record.externalOp,
        ...(req.expectedRemoteVersion ? { expectedRemoteVersion: req.expectedRemoteVersion } : {}),
      });
      if (retryOutcome.status === 'acked') {
        this.commitOverlays(record, lockKeys);
        this.transitionState(record, lockKeys, 'APPLIED', true, 'action_applied');
        return ok({
          actionId,
          state: 'APPLIED',
          taintStatus: record.taintStatus,
          planHash,
          lockOrderAcquired: lockKeys,
        });
      }
      if (retryOutcome.status === 'refused') {
        record.lastErrorCode = retryOutcome.code;
        record.lastErrorDetail = retryOutcome.message;
        this.transitionState(record, lockKeys, 'ROLLED_BACK', true, 'action_rolled_back');
        return ok({
          actionId,
          state: 'ROLLED_BACK',
          taintStatus: record.taintStatus,
          planHash,
          lockOrderAcquired: lockKeys,
        });
      }
      if (retryOutcome.status === 'drift_conflict') {
        record.lastErrorCode = 'DRIFT_CONFLICT';
        record.lastErrorDetail = retryOutcome.message;
        this.transitionState(record, lockKeys, 'DRIFT_CONFLICT', false, 'action_drift_conflict');
        return ok({
          actionId,
          state: 'DRIFT_CONFLICT',
          taintStatus: record.taintStatus,
          planHash,
          lockOrderAcquired: lockKeys,
        });
      }
    }

    // Retry budget exhausted (C6).
    record.lastErrorCode = 'RETRY_EXHAUSTED';
    record.lastErrorDetail = 'Idempotent retry budget exhausted without ack';
    this.transitionState(record, lockKeys, 'UNKNOWN_OUTCOME', false, 'action_unknown_outcome');
    return ok({
      actionId,
      state: 'UNKNOWN_OUTCOME',
      taintStatus: record.taintStatus,
      planHash,
      lockOrderAcquired: lockKeys,
    });
  }

  /**
   * Read-only reconciler pass (C7–C10, C13, C16).
   * Uses ONLY adapter.readOnlyProbe (never mutates remote state).
   */
  public async reconcileAction(actionId: string): Promise<Result<LedgerState>> {
    const record = this.journal.get(actionId);
    if (!record) return err('TARGET_NOT_FOUND', `Action "${actionId}" not found`);
    const lockKeys = canonicalLockKeyOrder([
      { entityType: record.entityType, entityId: record.entityId },
      ...record.localOverlays.map((ov) => ({ entityType: ov.entityType, entityId: ov.entityId })),
    ]);

    if (!record.dispatchedAtIso) {
      const check = await verifyTokenForDispatch(record.token, this.now(), this.deps.revocation);
      if (!check.ok) {
        record.lastErrorCode = check.error.code;
        record.lastErrorDetail = check.error.message;
        this.transitionState(record, lockKeys, 'ABORTED_EXPIRED', true, 'action_aborted_expired');
        return ok('ABORTED_EXPIRED');
      }
      return ok(record.state);
    }

    const adapter = this.adapters.get(record.actionType);
    if (record.adapterTier === 'human_gated_non_idempotent' || !adapter?.readOnlyProbe) {
      this.transitionState(record, lockKeys, 'UNKNOWN_OUTCOME', false, 'action_unknown_outcome');
      return ok('UNKNOWN_OUTCOME');
    }

    const probe = await adapter.readOnlyProbe({
      entityType: record.entityType,
      entityId: record.entityId,
      correlationId: record.correlationId,
    });

    if (probe.status === 'correlation_present') {
      this.commitOverlays(record, lockKeys);
      this.transitionState(record, lockKeys, 'APPLIED', true, 'reconciled_applied');
      return ok('APPLIED');
    }
    if (probe.status === 'correlation_absent_final') {
      this.transitionState(record, lockKeys, 'ROLLED_BACK', true, 'reconciled_rolled_back');
      return ok('ROLLED_BACK');
    }
    if (probe.status === 'correlation_mismatch_overwritten') {
      record.lastErrorCode = 'DRIFT_CONFLICT';
      record.lastErrorDetail = `Expected correlationId "${record.correlationId}", observed "${probe.observedCorrelationId}"`;
      this.transitionState(record, lockKeys, 'DRIFT_CONFLICT', false, 'reconciled_drift_conflict');
      return ok('DRIFT_CONFLICT');
    }

    record.lastErrorCode = 'PROBE_AMBIGUOUS';
    record.lastErrorDetail = probe.message;
    this.transitionState(record, lockKeys, 'UNKNOWN_OUTCOME', false, 'reconciled_unknown');
    return ok('UNKNOWN_OUTCOME');
  }

  /**
   * Explicit operator resolution for UNKNOWN_OUTCOME / DRIFT_CONFLICT with mandatory evidence.
   * No timer may ever auto-release an ambiguous fence.
   */
  public resolveByOperator(args: {
    readonly actionId: string;
    readonly operatorToken: DelegatedToken | undefined;
    readonly resolution: 'APPLIED' | 'ROLLED_BACK' | 'DRIFT_CONFLICT';
    readonly evidenceRef: string;
  }): Result<LedgerState> {
    const roleCheck = evaluateActionRoles(args.operatorToken, ['visra_operator', 'admin']);
    if (!roleCheck.ok) return roleCheck;
    if (!args.evidenceRef.trim()) {
      return err('INVALID_OPERATOR_EVIDENCE', 'Operator resolution requires non-empty evidenceRef');
    }
    const record = this.journal.get(args.actionId);
    if (!record) return err('TARGET_NOT_FOUND', `Action "${args.actionId}" not found`);
    if (record.state !== 'UNKNOWN_OUTCOME' && record.state !== 'DRIFT_CONFLICT') {
      return err('INVALID_PARAMS', `Action in state "${record.state}" cannot be resolved by operator`);
    }
    const lockKeys = canonicalLockKeyOrder([
      { entityType: record.entityType, entityId: record.entityId },
      ...record.localOverlays.map((ov) => ({ entityType: ov.entityType, entityId: ov.entityId })),
    ]);
    if (args.resolution === 'APPLIED') {
      this.commitOverlays(record, lockKeys);
    }
    this.transitionState(record, lockKeys, args.resolution, true, 'operator_resolved', {
      operatorActorId: args.operatorToken?.actorId ?? '',
      evidenceRef: args.evidenceRef,
    });
    return ok(args.resolution);
  }

  private commitOverlays(record: JournalRecord, _lockKeys: readonly EntityKey[]): void {
    const overlayUpdates = buildOverlayMap(record.localOverlays);
    for (const [key, changes] of overlayUpdates.entries()) {
      const existing = this.overlay.get(key) ?? {};
      this.overlay.set(key, { ...existing, ...changes });
    }
  }

  private transitionState(
    record: JournalRecord,
    lockKeys: readonly EntityKey[],
    nextState: LedgerState,
    releaseFence: boolean,
    eventType: string,
    extraDetail: JsonObject = {},
  ): void {
    record.state = nextState;
    record.updatedAtIso = this.now();
    for (const key of lockKeys) {
      const fk = this.fenceKey(key.entityType, key.entityId);
      if (releaseFence) {
        this.fences.delete(fk);
      } else {
        const fence = this.fences.get(fk);
        if (fence) fence.lockState = nextState;
      }
    }
    this.appendAudit({
      actionId: record.actionId,
      eventType,
      actionType: record.actionType,
      entityType: record.entityType,
      entityId: record.entityId,
      actorId: record.actorId,
      callerChain: record.callerChain,
      outcomeState: nextState,
      ...(record.lastErrorCode ? { errorCode: record.lastErrorCode } : {}),
      detail: {
        correlationId: record.correlationId,
        taintStatus: record.taintStatus,
        planHash: record.planHash,
        ...extraDetail,
      },
      visibilityMarkings: record.visibilityMarkings,
    });
  }
}
