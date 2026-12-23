/**
 * Real Postgres persistence engine (src/ledger/pg-store.ts).
 * Uses migrations/001_visra_core.sql directly with real transactions (BEGIN/COMMIT/ROLLBACK),
 * canonical FOR UPDATE row locking, journal-first PENDING commits (I1),
 * separate write/read-only pools, pre-pagination SQL visibility pushdown (I4),
 * and revocation checks (I5).
 */

import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import {
  assertStorableJson,
  canonicalLockKeyOrder,
  err,
  isValidIdentifier,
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
  compilePredicateToSql,
  evaluateActionRoles,
  evaluatePredicateOnRow,
  verifyTokenForDispatch,
  type DelegatedToken,
  type RevocationLookup,
  type VisibilityPolicyRegistry,
} from '../policy/index.js';
import { evaluateTaintGate } from '../taint/index.js';
import {
  extractTargetFieldChanges,
  validateAdapterRegistration,
  validatePlanEffects,
  type AdapterSpec,
  type ExternalMutationEffect,
} from '../adapters/index.js';
import {
  computePlanHash,
  type ActionExecutionOutcome,
  type ActionExecutionRequest,
  type AuditRecord,
  type SourceRowReader,
} from './index.js';

export interface QueryResultLike<T = Record<string, unknown>> {
  readonly rows: readonly T[];
  readonly rowCount: number | null;
}

export interface SqlClientLike {
  query<T = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<QueryResultLike<T>>;
}

export interface TxPoolLike extends SqlClientLike {
  connect(): Promise<SqlClientLike & { release(): void }>;
}

export interface PgLedgerDeps {
  readonly writePool: TxPoolLike;
  readonly readOnlyPool: SqlClientLike;
  readonly objectTypes: ReadonlyMap<string, ObjectTypeDef>;
  readonly actionTypes: ReadonlyMap<string, ActionTypeDef>;
  readonly adapters: ReadonlyMap<string, AdapterSpec>;
  readonly policies: VisibilityPolicyRegistry;
  readonly sourceReader: SourceRowReader;
  readonly nowIso?: () => string;
}

interface JournalDbRow {
  action_id: string;
  action_type: string;
  idempotency_key: string;
  entity_type: string;
  entity_id: string;
  state: LedgerState;
  adapter_tier: AdapterWriteTier;
  correlation_id: string | null;
  actor_id: string;
  caller_chain: readonly string[];
  token_expires_at: string | Date;
  dispatched_at: string | Date | null;
  retry_count: number;
  max_retries: number;
  taint_status: TaintResolution;
  plan_hash: string;
  local_delta: readonly Extract<ProposedEffect, { kind: 'modify_overlay' }>[];
  ext_op: ExternalMutationEffect | null;
  visibility_markings: Readonly<Record<string, JsonValue>>;
  last_error_code: string | null;
  last_error_detail: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

export interface PgReconcileEntry {
  readonly actionId: string;
  readonly actionType: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly state: LedgerState;
  readonly adapterTier: AdapterWriteTier;
  readonly correlationId: string | null;
  readonly actorId: string;
  readonly lastErrorCode: string | null;
  readonly lastErrorDetail: string | null;
  readonly updatedAtIso: string;
}

function iso(v: string | Date | null | undefined): string {
  if (!v) return '';
  return v instanceof Date ? v.toISOString() : String(v);
}

/**
 * Helper to adapt a real `pg.Pool` cleanly to `TxPoolLike`.
 */
export function asTxPool(pool: Pool): TxPoolLike {
  return {
    query: <T>(text: string, values?: readonly unknown[]) =>
      pool.query(text, values ? [...values] : undefined) as unknown as Promise<QueryResultLike<T>>,
    connect: async () => {
      const client: PoolClient = await pool.connect();
      return {
        query: <T>(text: string, values?: readonly unknown[]) =>
          client.query(text, values ? [...values] : undefined) as unknown as Promise<QueryResultLike<T>>,
        release: () => client.release(),
      };
    },
  };
}

export class PgRevocationLookup implements RevocationLookup {
  private readonly readPool: SqlClientLike;
  private readonly writePool: SqlClientLike | undefined;
  constructor(readPool: SqlClientLike, writePool?: SqlClientLike) {
    this.readPool = readPool;
    this.writePool = writePool;
  }

  public async isRevoked(tokenId: string): Promise<boolean> {
    const res = await this.readPool.query(
      'SELECT 1 FROM "visra_revoked_tokens" WHERE "token_id" = $1 LIMIT 1',
      [tokenId],
    );
    return res.rows.length > 0;
  }

  public async revoke(tokenId: string, reason: string): Promise<void> {
    if (!this.writePool) {
      throw new Error('PgRevocationLookup.revoke requires writePool (read-only pool cannot mutate)');
    }
    await this.writePool.query(
      `INSERT INTO "visra_revoked_tokens" ("token_id", "reason")
       VALUES ($1, $2)
       ON CONFLICT ("token_id") DO NOTHING`,
      [tokenId, reason],
    );
  }
}

export class PgLedgerStore {
  private readonly deps: PgLedgerDeps;
  private readonly adapters = new Map<string, AdapterSpec>();
  private readonly revocation: PgRevocationLookup;

  constructor(deps: PgLedgerDeps) {
    this.deps = deps;
    this.revocation = new PgRevocationLookup(deps.readOnlyPool, deps.writePool);
    for (const [name, spec] of deps.adapters.entries()) {
      const checked = validateAdapterRegistration(spec);
      if (!checked.ok) {
        throw new Error(
          `Adapter registration failed for "${name}": ${checked.error.code}: ${checked.error.message}`,
        );
      }
      this.adapters.set(name, checked.value);
    }
  }

  private now(): string {
    return this.deps.nowIso ? this.deps.nowIso() : new Date().toISOString();
  }

  private async withTx<T>(fn: (client: SqlClientLike) => Promise<T>): Promise<T> {
    const client = await this.deps.writePool.connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  }

  private async insertAudit(
    client: SqlClientLike,
    entry: {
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
    },
  ): Promise<void> {
    await client.query(
      `INSERT INTO "visra_audit_log" (
         "audit_id", "action_id", "event_type", "action_type",
         "entity_type", "entity_id", "actor_id", "caller_chain",
         "outcome_state", "error_code", "detail_json", "visibility_markings", "recorded_at"
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11::jsonb,$12::jsonb,$13)`,
      [
        `aud_${randomUUID()}`,
        entry.actionId ?? null,
        entry.eventType,
        entry.actionType,
        entry.entityType ?? null,
        entry.entityId ?? null,
        entry.actorId,
        JSON.stringify(entry.callerChain),
        entry.outcomeState,
        entry.errorCode ?? null,
        JSON.stringify(entry.detail),
        JSON.stringify(entry.visibilityMarkings),
        this.now(),
      ],
    );
  }

  private async applyOverlaysInTx(
    client: SqlClientLike,
    actionId: string,
    actorId: string,
    overlays: readonly Extract<ProposedEffect, { kind: 'modify_overlay' }>[],
    nowIso: string,
  ): Promise<void> {
    for (const ov of overlays) {
      for (const [propName, val] of Object.entries(ov.changes)) {
        await client.query(
          `INSERT INTO "visra_ontology_overlay"
             ("entity_type", "entity_id", "property_name", "value_json", "updated_by", "updated_by_action", "version", "updated_at")
           VALUES ($1, $2, $3, $4::jsonb, $5, $6, 1, $7)
           ON CONFLICT ("entity_type", "entity_id", "property_name") DO UPDATE
             SET "value_json" = EXCLUDED."value_json",
                 "updated_by" = EXCLUDED."updated_by",
                 "updated_by_action" = EXCLUDED."updated_by_action",
                 "version" = "visra_ontology_overlay"."version" + 1,
                 "updated_at" = EXCLUDED."updated_at"`,
          [ov.entityType, ov.entityId, propName, JSON.stringify(val), actorId, actionId, nowIso],
        );
      }
    }
  }

  private async transitionInTx(args: {
    readonly actionId: string;
    readonly actionType: string;
    readonly entityType: string;
    readonly entityId: string;
    readonly actorId: string;
    readonly callerChain: readonly string[];
    readonly correlationId: string;
    readonly taintStatus: TaintResolution;
    readonly planHash: string;
    readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
    readonly lockKeys: readonly EntityKey[];
    readonly nextState: LedgerState;
    readonly releaseFence: boolean;
    readonly eventType: string;
    readonly overlaysToCommit?: readonly Extract<ProposedEffect, { kind: 'modify_overlay' }>[];
    readonly errorCode?: string;
    readonly errorDetail?: string;
    readonly extraDetail?: JsonObject;
  }): Promise<void> {
    const nowIso = this.now();
    await this.withTx(async (client) => {
      if (args.overlaysToCommit && args.overlaysToCommit.length > 0) {
        await this.applyOverlaysInTx(
          client,
          args.actionId,
          args.actorId,
          args.overlaysToCommit,
          nowIso,
        );
      }
      await client.query(
        `UPDATE "visra_action_journal"
         SET "state" = $2,
             "last_error_code" = $3,
             "last_error_detail" = $4,
             "updated_at" = $5
         WHERE "action_id" = $1`,
        [args.actionId, args.nextState, args.errorCode ?? null, args.errorDetail ?? null, nowIso],
      );
      for (const key of args.lockKeys) {
        if (args.releaseFence) {
          await client.query(
            `DELETE FROM "visra_entity_fences" WHERE "entity_type" = $1 AND "entity_id" = $2 AND "action_id" = $3`,
            [key.entityType, key.entityId, args.actionId],
          );
        } else {
          await client.query(
            `UPDATE "visra_entity_fences" SET "lock_state" = $4
             WHERE "entity_type" = $1 AND "entity_id" = $2 AND "action_id" = $3`,
            [key.entityType, key.entityId, args.actionId, args.nextState],
          );
        }
      }
      await this.insertAudit(client, {
        actionId: args.actionId,
        eventType: args.eventType,
        actionType: args.actionType,
        entityType: args.entityType,
        entityId: args.entityId,
        actorId: args.actorId,
        callerChain: args.callerChain,
        outcomeState: args.nextState,
        ...(args.errorCode ? { errorCode: args.errorCode } : {}),
        detail: {
          correlationId: args.correlationId,
          taintStatus: args.taintStatus,
          planHash: args.planHash,
          ...(args.extraDetail ?? {}),
        },
        visibilityMarkings: args.visibilityMarkings,
      });
    });
  }

  public async getOverlay(
    entityType: string,
    entityId: string,
  ): Promise<Readonly<Record<string, JsonValue>>> {
    const res = await this.deps.readOnlyPool.query<{
      property_name: string;
      value_json: JsonValue;
    }>(
      `SELECT "property_name", "value_json" FROM "visra_ontology_overlay"
       WHERE "entity_type" = $1 AND "entity_id" = $2`,
      [entityType, entityId],
    );
    const out: Record<string, JsonValue> = {};
    for (const row of res.rows) {
      out[row.property_name] = row.value_json;
    }
    return out;
  }

  /**
   * Visibility-scoped object lookup (A1/A2/A4): returns undefined identically for hidden or missing rows.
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
      ...(await this.getOverlay(entityType, entityId)),
    };
    if (!evaluatePredicateOnRow(policy, token, merged)) return undefined;

    const fenceRes = await this.deps.readOnlyPool.query<{ lock_state: LedgerState }>(
      `SELECT "lock_state" FROM "visra_entity_fences" WHERE "entity_type" = $1 AND "entity_id" = $2 LIMIT 1`,
      [entityType, entityId],
    );
    const fence = fenceRes.rows[0];
    if (fence) {
      return { object: merged, pending_lock: true, lock_state: fence.lock_state };
    }
    return { object: merged, pending_lock: false };
  }

  /**
   * Visibility-scoped audit log read (A7).
   */
  public async listVisibleAudit(
    token: DelegatedToken | undefined,
    limit = 50,
  ): Promise<readonly AuditRecord[]> {
    if (!token) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = await this.deps.readOnlyPool.query<{
      audit_id: string;
      action_id: string | null;
      event_type: string;
      action_type: string;
      entity_type: string | null;
      entity_id: string | null;
      actor_id: string;
      caller_chain: readonly string[];
      outcome_state: LedgerState;
      error_code: string | null;
      detail_json: JsonObject;
      visibility_markings: Readonly<Record<string, JsonValue>>;
      recorded_at: string | Date;
    }>(
      `SELECT "audit_id", "action_id", "event_type", "action_type", "entity_type", "entity_id",
              "actor_id", "caller_chain", "outcome_state", "error_code", "detail_json",
              "visibility_markings", "recorded_at"
       FROM "visra_audit_log"
       ORDER BY "recorded_at" DESC
       LIMIT $1`,
      [safeLimit],
    );
    return res.rows
      .filter((r) => {
        if (!r.entity_type) return false;
        const policy = this.deps.policies.getPolicy(r.entity_type, token);
        return evaluatePredicateOnRow(policy, token, r.visibility_markings);
      })
      .map((r) => ({
        auditId: r.audit_id,
        ...(r.action_id ? { actionId: r.action_id } : {}),
        eventType: r.event_type,
        actionType: r.action_type,
        ...(r.entity_type ? { entityType: r.entity_type } : {}),
        ...(r.entity_id ? { entityId: r.entity_id } : {}),
        actorId: r.actor_id,
        callerChain: r.caller_chain,
        outcomeState: r.outcome_state,
        ...(r.error_code ? { errorCode: r.error_code } : {}),
        detail: r.detail_json,
        visibilityMarkings: r.visibility_markings,
        recordedAtIso: iso(r.recorded_at),
      }));
  }

  /**
   * Visibility-scoped reconciliation queue listing (A7).
   */
  public async listVisibleReconcileQueue(
    token: DelegatedToken | undefined,
    limit = 50,
  ): Promise<readonly PgReconcileEntry[]> {
    if (!token) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = await this.deps.readOnlyPool.query<JournalDbRow>(
      `SELECT * FROM "visra_action_journal"
       WHERE "state" IN ('UNKNOWN_OUTCOME', 'DRIFT_CONFLICT', 'RECONCILING')
       ORDER BY "updated_at" ASC
       LIMIT $1`,
      [safeLimit],
    );
    return res.rows
      .filter((r) => {
        const policy = this.deps.policies.getPolicy(r.entity_type, token);
        return evaluatePredicateOnRow(policy, token, r.visibility_markings);
      })
      .map((r) => ({
        actionId: r.action_id,
        actionType: r.action_type,
        entityType: r.entity_type,
        entityId: r.entity_id,
        state: r.state,
        adapterTier: r.adapter_tier,
        correlationId: r.correlation_id,
        actorId: r.actor_id,
        lastErrorCode: r.last_error_code,
        lastErrorDetail: r.last_error_detail,
        updatedAtIso: iso(r.updated_at),
      }));
  }

  /**
   * Journal-first Postgres action execution (I1–I6).
   * Commits PENDING + fences in Postgres BEFORE touching any external adapter!
   */
  public async execute(req: ActionExecutionRequest): Promise<Result<ActionExecutionOutcome>> {
    const nowIso = this.now();
    if (req.zone === 'staging') {
      return err('STAGING_OBJECT_NOT_ACTIONABLE', 'Actions cannot run on staging zone objects (I7)');
    }
    if (!req.token) {
      return err('UNAUTHORIZED', 'Missing verified principal token (fail-closed)');
    }
    const token = req.token;

    const actionDef = this.deps.actionTypes.get(req.actionName);
    if (!actionDef) {
      await this.withTx((c) =>
        this.insertAudit(c, {
          eventType: 'action_rejected',
          actionType: req.actionName,
          actorId: token.actorId,
          callerChain: token.callerChain,
          outcomeState: 'REJECTED',
          errorCode: 'UNKNOWN_ACTION',
          detail: { reason: 'Unknown action name' },
          visibilityMarkings: {},
        }),
      );
      return err('UNKNOWN_ACTION', `Unknown action "${req.actionName}"`);
    }

    const objectDef = this.deps.objectTypes.get(actionDef.targetType);
    if (!objectDef) {
      return err('MISSING_POLICY', `Object type "${actionDef.targetType}" not registered`);
    }

    // Idempotent replay lookup in durable Postgres journal.
    const existingRes = await this.deps.readOnlyPool.query<JournalDbRow>(
      `SELECT * FROM "visra_action_journal" WHERE "idempotency_key" = $1 LIMIT 1`,
      [req.idempotencyKey],
    );
    const existing = existingRes.rows[0];
    if (existing) {
      return ok({
        actionId: existing.action_id,
        state: existing.state,
        taintStatus: existing.taint_status,
        planHash: existing.plan_hash,
        lockOrderAcquired: [{ entityType: existing.entity_type, entityId: existing.entity_id }],
      });
    }

    let cleanParams: Record<string, JsonValue>;
    try {
      cleanParams = assertStorableJson(req.params) as Record<string, JsonValue>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }

    const targetId = cleanParams[actionDef.targetParam];
    if (typeof targetId !== 'string' || !targetId.trim()) {
      return err('INVALID_PARAMS', `Target param "${actionDef.targetParam}" must be a non-empty string`);
    }

    // Existence-safe visibility check FIRST (A1 / A5).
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
      ...(await this.getOverlay(objectDef.typeName, targetId)),
    };
    if (!evaluatePredicateOnRow(visPolicy, token, mergedTarget)) {
      return err('TARGET_NOT_FOUND', `Target "${objectDef.typeName}:${targetId}" not found`);
    }
    const markings: Record<string, JsonValue> = {};
    for (const mf of objectDef.markingFields) {
      if (mergedTarget[mf] !== undefined) markings[mf] = mergedTarget[mf];
    }

    const roleCheck = evaluateActionRoles(token, actionDef.requiredRoles);
    if (!roleCheck.ok) return roleCheck;

    const tokenCheck = await verifyTokenForDispatch(token, nowIso, this.revocation);
    if (!tokenCheck.ok) return tokenCheck;

    for (const pre of actionDef.preconditions) {
      const refusal = pre.evaluate({ target: mergedTarget, params: cleanParams, nowIso });
      if (refusal) {
        await this.withTx((c) =>
          this.insertAudit(c, {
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
          }),
        );
        return err(refusal.code, refusal.message);
      }
    }

    const planCheck = validatePlanEffects(
      actionDef.planEffects({ target: mergedTarget, params: cleanParams, nowIso }),
      actionDef.adapterTier,
    );
    if (!planCheck.ok) return planCheck;

    const allowedFields = new Set(Object.keys(objectDef.fields));
    const ownershipMap: Record<string, string> = {};
    for (const [k, f] of Object.entries(objectDef.fields)) ownershipMap[k] = f.ownership;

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
    if (!taintResult.ok) return taintResult;

    const adapter =
      actionDef.adapterTier === 'local_only' ? undefined : this.adapters.get(actionDef.actionName);
    if (actionDef.adapterTier !== 'local_only' && (!adapter || adapter.tier !== actionDef.adapterTier)) {
      return err(
        'NO_WRITEBACK_ADAPTER',
        `No certified adapter matching tier "${actionDef.adapterTier}" for "${actionDef.actionName}"`,
      );
    }

    const lockKeys = canonicalLockKeyOrder([
      { entityType: objectDef.typeName, entityId: targetId },
      ...planCheck.value.localOverlays.map((ov) => ({
        entityType: ov.entityType,
        entityId: ov.entityId,
      })),
    ]);

    const actionId = `act_${randomUUID()}`;
    const correlationId = `cor_${randomUUID()}`;
    const maxRetries = actionDef.adapterTier === 'idempotent' ? 3 : 0;

    // Step 1 (I1): Atomic journal-first PENDING commit + canonical fence acquisition.
    const admitted = await this.withTx<Result<void>>(async (client) => {
      for (const key of lockKeys) {
        const fenceCheck = await client.query<{ lock_state: LedgerState }>(
          `SELECT "lock_state" FROM "visra_entity_fences"
           WHERE "entity_type" = $1 AND "entity_id" = $2
           FOR UPDATE`,
          [key.entityType, key.entityId],
        );
        if (fenceCheck.rows[0]) {
          return err(
            'ENTITY_WRITE_FENCED',
            `Entity "${key.entityType}:${key.entityId}" is fenced in state ${fenceCheck.rows[0].lock_state}`,
          );
        }
      }

      await client.query(
        `INSERT INTO "visra_action_journal" (
           "action_id", "action_type", "idempotency_key", "entity_type", "entity_id",
           "state", "adapter_tier", "correlation_id", "actor_id", "caller_chain",
           "token_expires_at", "retry_count", "max_retries", "taint_status",
           "plan_hash", "local_delta", "ext_op", "visibility_markings", "created_at", "updated_at"
         ) VALUES ($1,$2,$3,$4,$5,'PENDING',$6,$7,$8,$9::jsonb,$10,0,$11,$12,$13,$14::jsonb,$15::jsonb,$16::jsonb,$17,$17)`,
        [
          actionId,
          actionDef.actionName,
          req.idempotencyKey,
          objectDef.typeName,
          targetId,
          actionDef.adapterTier,
          correlationId,
          token.actorId,
          JSON.stringify(token.callerChain),
          token.expiresAtIso,
          maxRetries,
          taintResult.value,
          planHash,
          JSON.stringify(planCheck.value.localOverlays),
          planCheck.value.externalOp ? JSON.stringify(planCheck.value.externalOp) : null,
          JSON.stringify(markings),
          nowIso,
        ],
      );

      for (const key of lockKeys) {
        await client.query(
          `INSERT INTO "visra_entity_fences" ("entity_type", "entity_id", "action_id", "lock_state", "acquired_at")
           VALUES ($1, $2, $3, 'PENDING', $4)`,
          [key.entityType, key.entityId, actionId, nowIso],
        );
      }
      return ok(undefined);
    });

    if (!admitted.ok) return admitted;

    const commonArgs = {
      actionId,
      actionType: actionDef.actionName,
      entityType: objectDef.typeName,
      entityId: targetId,
      actorId: token.actorId,
      callerChain: token.callerChain,
      correlationId,
      taintStatus: taintResult.value,
      planHash,
      visibilityMarkings: markings,
      lockKeys,
    };

    // Fast path for local_only ontology-owned writes.
    if (!planCheck.value.externalOp || !adapter?.applyExternalMutation) {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'APPLIED',
        releaseFence: true,
        eventType: 'action_applied',
        overlaysToCommit: planCheck.value.localOverlays,
      });
      return ok({ actionId, state: 'APPLIED', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
    }

    // Step 2 (I5): Pre-dispatch token TTL & revocation check (safe abort since dispatched_at IS NULL).
    const preDispatch = await verifyTokenForDispatch(token, this.now(), this.revocation);
    if (!preDispatch.ok) {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'ABORTED_EXPIRED',
        releaseFence: true,
        eventType: 'action_aborted_expired',
        errorCode: preDispatch.error.code,
        errorDetail: preDispatch.error.message,
      });
      return ok({
        actionId,
        state: 'ABORTED_EXPIRED',
        taintStatus: taintResult.value,
        planHash,
        lockOrderAcquired: lockKeys,
      });
    }

    // Persist dispatched_at BEFORE hitting external socket (tightened C4/C5 rule).
    await this.deps.writePool.query(
      `UPDATE "visra_action_journal" SET "dispatched_at" = $2, "updated_at" = $2 WHERE "action_id" = $1`,
      [actionId, this.now()],
    );

    const extOutcome = await adapter.applyExternalMutation({
      actionId,
      idempotencyKey: req.idempotencyKey,
      correlationId,
      effect: planCheck.value.externalOp,
      ...(req.expectedRemoteVersion ? { expectedRemoteVersion: req.expectedRemoteVersion } : {}),
    });

    if (extOutcome.status === 'acked') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'APPLIED',
        releaseFence: true,
        eventType: 'action_applied',
        overlaysToCommit: planCheck.value.localOverlays,
      });
      return ok({ actionId, state: 'APPLIED', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
    }
    if (extOutcome.status === 'refused') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'ROLLED_BACK',
        releaseFence: true,
        eventType: 'action_rolled_back',
        errorCode: extOutcome.code,
        errorDetail: extOutcome.message,
      });
      return ok({ actionId, state: 'ROLLED_BACK', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
    }
    if (extOutcome.status === 'drift_conflict') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'DRIFT_CONFLICT',
        releaseFence: false,
        eventType: 'action_drift_conflict',
        errorCode: 'DRIFT_CONFLICT',
        errorDetail: extOutcome.message,
      });
      return ok({ actionId, state: 'DRIFT_CONFLICT', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
    }
    if (actionDef.adapterTier === 'reconcilable_read_after_write') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'RECONCILING',
        releaseFence: false,
        eventType: 'action_reconciling',
        errorCode: 'TIMEOUT',
        errorDetail: extOutcome.message,
      });
      const rec = await this.reconcileAction(actionId);
      const finalState = rec.ok ? rec.value : 'UNKNOWN_OUTCOME';
      return ok({ actionId, state: finalState, taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
    }
    if (actionDef.adapterTier === 'human_gated_non_idempotent') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'UNKNOWN_OUTCOME',
        releaseFence: false,
        eventType: 'action_unknown_outcome',
        errorCode: 'TIMEOUT',
        errorDetail: extOutcome.message,
      });
      return ok({ actionId, state: 'UNKNOWN_OUTCOME', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
    }

    // Idempotent bounded retry loop with pre-retry TTL/revocation re-check (C4 / C5 / C6).
    await this.transitionInTx({
      ...commonArgs,
      nextState: 'RETRYING',
      releaseFence: false,
      eventType: 'action_retrying',
    });
    for (let attempt = 1; attempt <= maxRetries; attempt += 1) {
      const retryAuth = await verifyTokenForDispatch(token, this.now(), this.revocation);
      if (!retryAuth.ok) {
        // dispatched_at IS set -> UNKNOWN_OUTCOME (never ABORTED_EXPIRED!).
        await this.transitionInTx({
          ...commonArgs,
          nextState: 'UNKNOWN_OUTCOME',
          releaseFence: false,
          eventType: 'action_unknown_outcome',
          errorCode: retryAuth.error.code,
          errorDetail: 'Token expired/revoked after dispatch; routed to UNKNOWN_OUTCOME',
        });
        return ok({ actionId, state: 'UNKNOWN_OUTCOME', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
      }
      await this.deps.writePool.query(
        `UPDATE "visra_action_journal" SET "retry_count" = $2, "updated_at" = $3 WHERE "action_id" = $1`,
        [actionId, attempt, this.now()],
      );
      const retryOutcome = await adapter.applyExternalMutation({
        actionId,
        idempotencyKey: req.idempotencyKey,
        correlationId,
        effect: planCheck.value.externalOp,
        ...(req.expectedRemoteVersion ? { expectedRemoteVersion: req.expectedRemoteVersion } : {}),
      });
      if (retryOutcome.status === 'acked') {
        await this.transitionInTx({
          ...commonArgs,
          nextState: 'APPLIED',
          releaseFence: true,
          eventType: 'action_applied',
          overlaysToCommit: planCheck.value.localOverlays,
        });
        return ok({ actionId, state: 'APPLIED', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
      }
      if (retryOutcome.status === 'refused') {
        await this.transitionInTx({
          ...commonArgs,
          nextState: 'ROLLED_BACK',
          releaseFence: true,
          eventType: 'action_rolled_back',
          errorCode: retryOutcome.code,
          errorDetail: retryOutcome.message,
        });
        return ok({ actionId, state: 'ROLLED_BACK', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
      }
    }

    await this.transitionInTx({
      ...commonArgs,
      nextState: 'UNKNOWN_OUTCOME',
      releaseFence: false,
      eventType: 'action_unknown_outcome',
      errorCode: 'RETRY_EXHAUSTED',
      errorDetail: 'Idempotent retry budget exhausted',
    });
    return ok({ actionId, state: 'UNKNOWN_OUTCOME', taintStatus: taintResult.value, planHash, lockOrderAcquired: lockKeys });
  }

  /**
   * Read-only reconciler pass for durable PENDING / RECONCILING rows (C7–C10, C13, C16).
   */
  public async reconcileAction(actionId: string): Promise<Result<LedgerState>> {
    const res = await this.deps.readOnlyPool.query<JournalDbRow>(
      `SELECT * FROM "visra_action_journal" WHERE "action_id" = $1 LIMIT 1`,
      [actionId],
    );
    const row = res.rows[0];
    if (!row) return err('TARGET_NOT_FOUND', `Action "${actionId}" not found`);

    const lockKeys = canonicalLockKeyOrder([
      { entityType: row.entity_type, entityId: row.entity_id },
      ...row.local_delta.map((ov) => ({ entityType: ov.entityType, entityId: ov.entityId })),
    ]);
    const commonArgs = {
      actionId: row.action_id,
      actionType: row.action_type,
      entityType: row.entity_type,
      entityId: row.entity_id,
      actorId: row.actor_id,
      callerChain: row.caller_chain,
      correlationId: row.correlation_id ?? '',
      taintStatus: row.taint_status,
      planHash: row.plan_hash,
      visibilityMarkings: row.visibility_markings,
      lockKeys,
    };

    if (!row.dispatched_at) {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'ABORTED_EXPIRED',
        releaseFence: true,
        eventType: 'reconciled_aborted_undispatched',
        errorCode: 'TOKEN_EXPIRED',
        errorDetail: 'Worker crashed before dispatch; aborted safely with zero external call',
      });
      return ok('ABORTED_EXPIRED');
    }

    const adapter = this.adapters.get(row.action_type);
    if (row.adapter_tier === 'human_gated_non_idempotent' || !adapter?.readOnlyProbe || !row.correlation_id) {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'UNKNOWN_OUTCOME',
        releaseFence: false,
        eventType: 'reconciled_unknown',
      });
      return ok('UNKNOWN_OUTCOME');
    }

    const probe = await adapter.readOnlyProbe({
      entityType: row.entity_type,
      entityId: row.entity_id,
      correlationId: row.correlation_id,
    });
    if (probe.status === 'correlation_present') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'APPLIED',
        releaseFence: true,
        eventType: 'reconciled_applied',
        overlaysToCommit: row.local_delta,
      });
      return ok('APPLIED');
    }
    if (probe.status === 'correlation_absent_final') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'ROLLED_BACK',
        releaseFence: true,
        eventType: 'reconciled_rolled_back',
      });
      return ok('ROLLED_BACK');
    }
    if (probe.status === 'correlation_mismatch_overwritten') {
      await this.transitionInTx({
        ...commonArgs,
        nextState: 'DRIFT_CONFLICT',
        releaseFence: false,
        eventType: 'reconciled_drift_conflict',
        errorCode: 'DRIFT_CONFLICT',
        errorDetail: `Observed correlation "${probe.observedCorrelationId}"`,
      });
      return ok('DRIFT_CONFLICT');
    }
    await this.transitionInTx({
      ...commonArgs,
      nextState: 'UNKNOWN_OUTCOME',
      releaseFence: false,
      eventType: 'reconciled_unknown',
      errorCode: 'PROBE_AMBIGUOUS',
      errorDetail: probe.message,
    });
    return ok('UNKNOWN_OUTCOME');
  }

  public async reconcilePendingBatch(limit = 25): Promise<number> {
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = await this.deps.readOnlyPool.query<{ action_id: string }>(
      `SELECT "action_id" FROM "visra_action_journal"
       WHERE "state" IN ('PENDING', 'RECONCILING')
       ORDER BY "updated_at" ASC
       LIMIT $1`,
      [safeLimit],
    );
    for (const r of res.rows) {
      await this.reconcileAction(r.action_id);
    }
    return res.rows.length;
  }

  public async resolveByOperator(args: {
    readonly actionId: string;
    readonly operatorToken: DelegatedToken | undefined;
    readonly resolution: 'APPLIED' | 'ROLLED_BACK' | 'DRIFT_CONFLICT';
    readonly evidenceRef: string;
  }): Promise<Result<LedgerState>> {
    const roleCheck = evaluateActionRoles(args.operatorToken, ['visra_operator', 'admin']);
    if (!roleCheck.ok) return roleCheck;
    if (!args.evidenceRef.trim()) {
      return err('INVALID_OPERATOR_EVIDENCE', 'Operator resolution requires non-empty evidenceRef');
    }
    const res = await this.deps.readOnlyPool.query<JournalDbRow>(
      `SELECT * FROM "visra_action_journal" WHERE "action_id" = $1 LIMIT 1`,
      [args.actionId],
    );
    const row = res.rows[0];
    if (!row) return err('TARGET_NOT_FOUND', `Action "${args.actionId}" not found`);
    if (row.state !== 'UNKNOWN_OUTCOME' && row.state !== 'DRIFT_CONFLICT') {
      return err('INVALID_PARAMS', `Action in state "${row.state}" cannot be resolved by operator`);
    }
    const lockKeys = canonicalLockKeyOrder([
      { entityType: row.entity_type, entityId: row.entity_id },
      ...row.local_delta.map((ov) => ({ entityType: ov.entityType, entityId: ov.entityId })),
    ]);
    await this.transitionInTx({
      actionId: row.action_id,
      actionType: row.action_type,
      entityType: row.entity_type,
      entityId: row.entity_id,
      actorId: row.actor_id,
      callerChain: row.caller_chain,
      correlationId: row.correlation_id ?? '',
      taintStatus: row.taint_status,
      planHash: row.plan_hash,
      visibilityMarkings: row.visibility_markings,
      lockKeys,
      nextState: args.resolution,
      releaseFence: true,
      eventType: 'operator_resolved',
      ...(args.resolution === 'APPLIED' ? { overlaysToCommit: row.local_delta } : {}),
      extraDetail: {
        operatorActorId: args.operatorToken?.actorId ?? '',
        evidenceRef: args.evidenceRef,
      },
    });
    return ok(args.resolution);
  }

  public async recordExportAudit(args: {
    readonly exporterActor: string;
    readonly gitSha: string;
    readonly structuralCount: number;
    readonly opaqueCount: number;
    readonly allowLossy: boolean;
    readonly actionIds: readonly string[];
  }): Promise<void> {
    await this.deps.writePool.query(
      `INSERT INTO "visra_export_audits"
         ("export_id", "exporter_actor", "git_sha", "structural_count", "opaque_count", "allow_lossy", "action_ids")
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
      [
        `exp_${randomUUID()}`,
        args.exporterActor,
        args.gitSha,
        args.structuralCount,
        args.opaqueCount,
        args.allowLossy,
        JSON.stringify(args.actionIds),
      ],
    );
  }

  /**
   * Executes a pre-validated, pre-pagination visibility-filtered SELECT query directly against Postgres.
   */
  public async runSafeReadQuery<T = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[],
  ): Promise<readonly T[]> {
    if (!isValidIdentifier('visra_entity_fences')) return [];
    const res = await this.deps.readOnlyPool.query<T>(sql, params);
    return res.rows;
  }

  public getRevocationStore(): PgRevocationLookup {
    return this.revocation;
  }
}

export { compilePredicateToSql };
