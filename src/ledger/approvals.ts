/**
 * Durable Postgres Human Approval Store (src/ledger/approvals.ts).
 * Manages `visra_approval_requests` bound to exact `plan_hash` (I6 / T6 / T7):
 *   - Visibility-scoped reads (A7-safe: unauthorized callers cannot see pending approvals).
 *   - Human-only decisions (agent:* callers forbidden).
 *   - Default four-eyes rule (requester cannot approve their own high-impact request).
 *   - Atomic FOR UPDATE transition preventing double-decision races.
 */

import { randomUUID } from 'node:crypto';
import {
  assertStorableJson,
  err,
  ok,
  type JsonObject,
  type JsonValue,
  type Result,
} from '../contract/index.js';
import {
  evaluateActionRoles,
  evaluatePredicateOnRow,
  type DelegatedToken,
  type VisibilityPolicyRegistry,
} from '../policy/index.js';
import type { HumanApprovalGrant } from '../taint/index.js';
import type { SqlClientLike, TxPoolLike } from './pg-store.js';

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED';

export interface ApprovalRequestRecord {
  readonly approvalId: string;
  readonly actionName: string;
  readonly idempotencyKey: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly params: JsonObject;
  readonly planHash: string;
  readonly proposedDiff: JsonObject;
  readonly taintReasons: readonly string[];
  readonly requestedBy: string;
  readonly callerChain: readonly string[];
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly status: ApprovalStatus;
  readonly decidedBy?: string;
  readonly decisionNote?: string;
  readonly decidedAtIso?: string;
  readonly expiresAtIso: string;
  readonly createdAtIso: string;
}

interface ApprovalDbRow {
  approval_id: string;
  action_name: string;
  idempotency_key: string;
  entity_type: string;
  entity_id: string;
  params_json: JsonObject;
  plan_hash: string;
  proposed_diff_json: JsonObject;
  taint_reasons_json: readonly string[];
  requested_by: string;
  caller_chain: readonly string[];
  visibility_markings: Readonly<Record<string, JsonValue>>;
  status: ApprovalStatus;
  decided_by: string | null;
  decision_note: string | null;
  decided_at: string | Date | null;
  expires_at: string | Date;
  created_at: string | Date;
}

function iso(v: string | Date | null | undefined): string {
  if (!v) return '';
  return v instanceof Date ? v.toISOString() : String(v);
}

function mapRow(r: ApprovalDbRow): ApprovalRequestRecord {
  return {
    approvalId: r.approval_id,
    actionName: r.action_name,
    idempotencyKey: r.idempotency_key,
    entityType: r.entity_type,
    entityId: r.entity_id,
    params: r.params_json,
    planHash: r.plan_hash,
    proposedDiff: r.proposed_diff_json,
    taintReasons: r.taint_reasons_json,
    requestedBy: r.requested_by,
    callerChain: r.caller_chain,
    visibilityMarkings: r.visibility_markings,
    status: r.status,
    ...(r.decided_by ? { decidedBy: r.decided_by } : {}),
    ...(r.decision_note ? { decisionNote: r.decision_note } : {}),
    ...(r.decided_at ? { decidedAtIso: iso(r.decided_at) } : {}),
    expiresAtIso: iso(r.expires_at),
    createdAtIso: iso(r.created_at),
  };
}

const DEFAULT_APPROVAL_TTL_SECONDS = 900; // 15 min
const MAX_APPROVAL_TTL_SECONDS = 86400; // 24 h

export class PgApprovalStore {
  private readonly writePool: TxPoolLike;
  private readonly readOnlyPool: SqlClientLike;
  private readonly policies: VisibilityPolicyRegistry;

  constructor(args: {
    readonly writePool: TxPoolLike;
    readonly readOnlyPool: SqlClientLike;
    readonly policies: VisibilityPolicyRegistry;
  }) {
    this.writePool = args.writePool;
    this.readOnlyPool = args.readOnlyPool;
    this.policies = args.policies;
  }

  public async createRequest(args: {
    readonly actionName: string;
    readonly idempotencyKey: string;
    readonly entityType: string;
    readonly entityId: string;
    readonly params: JsonObject;
    readonly planHash: string;
    readonly proposedDiff: JsonObject;
    readonly taintReasons: readonly string[];
    readonly requesterToken: DelegatedToken;
    readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
    readonly ttlSeconds?: number;
    readonly nowIso: string;
  }): Promise<Result<ApprovalRequestRecord>> {
    if (!args.planHash.trim() || !args.actionName.trim() || !args.idempotencyKey.trim()) {
      return err('INVALID_PARAMS', 'actionName, idempotencyKey, and planHash are required');
    }
    const ttl = args.ttlSeconds ?? DEFAULT_APPROVAL_TTL_SECONDS;
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_APPROVAL_TTL_SECONDS) {
      return err('INVALID_PARAMS', `ttlSeconds must be an integer between 1 and ${MAX_APPROVAL_TTL_SECONDS}`);
    }
    let cleanParams: JsonObject;
    let cleanDiff: JsonObject;
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanParams = assertStorableJson(args.params) as JsonObject;
      cleanDiff = assertStorableJson(args.proposedDiff) as JsonObject;
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }

    const approvalId = `apr_${randomUUID()}`;
    const expiresAtIso = new Date(Date.parse(args.nowIso) + ttl * 1000).toISOString();

    const client = await this.writePool.connect();
    try {
      await client.query('BEGIN');
      const res = await client.query<ApprovalDbRow>(
        `INSERT INTO "visra_approval_requests" (
           "approval_id", "action_name", "idempotency_key", "entity_type", "entity_id",
           "params_json", "plan_hash", "proposed_diff_json", "taint_reasons_json",
           "requested_by", "caller_chain", "visibility_markings", "status", "expires_at", "created_at"
         ) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb,$9::jsonb,$10,$11::jsonb,$12::jsonb,'PENDING',$13,$14)
         RETURNING *`,
        [
          approvalId,
          args.actionName,
          args.idempotencyKey,
          args.entityType,
          args.entityId,
          JSON.stringify(cleanParams),
          args.planHash,
          JSON.stringify(cleanDiff),
          JSON.stringify(args.taintReasons),
          args.requesterToken.actorId,
          JSON.stringify(args.requesterToken.callerChain),
          JSON.stringify(cleanMarkings),
          expiresAtIso,
          args.nowIso,
        ],
      );
      await client.query(
        `INSERT INTO "visra_audit_log" (
           "audit_id", "action_id", "event_type", "action_type",
           "entity_type", "entity_id", "actor_id", "caller_chain",
           "outcome_state", "error_code", "detail_json", "visibility_markings", "recorded_at"
         ) VALUES ($1,NULL,'approval_requested',$2,$3,$4,$5,$6::jsonb,'PENDING',NULL,$7::jsonb,$8::jsonb,$9)`,
        [
          `aud_${randomUUID()}`,
          args.actionName,
          args.entityType,
          args.entityId,
          args.requesterToken.actorId,
          JSON.stringify(args.requesterToken.callerChain),
          JSON.stringify({ approvalId, planHash: args.planHash, expiresAtIso }),
          JSON.stringify(cleanMarkings),
          args.nowIso,
        ],
      );
      await client.query('COMMIT');
      const row = res.rows[0];
      if (!row) return err('INVALID_PARAMS', 'Approval insert returned no row');
      return ok(mapRow(row));
    } catch (e) {
      await client.query('ROLLBACK');
      return err('INVALID_PARAMS', e instanceof Error ? e.message : String(e));
    } finally {
      client.release();
    }
  }

  public async listVisiblePending(
    token: DelegatedToken | undefined,
    limit = 50,
  ): Promise<readonly ApprovalRequestRecord[]> {
    if (!token) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = await this.readOnlyPool.query<ApprovalDbRow>(
      `SELECT * FROM "visra_approval_requests"
       WHERE "status" = 'PENDING'
       ORDER BY "created_at" ASC
       LIMIT $1`,
      [safeLimit],
    );
    return res.rows
      .filter((r) => {
        const policy = this.policies.getPolicy(r.entity_type, token);
        return evaluatePredicateOnRow(policy, token, r.visibility_markings);
      })
      .map(mapRow);
  }

  public async decideRequest(args: {
    readonly approvalId: string;
    readonly approverToken: DelegatedToken | undefined;
    readonly decision: 'APPROVED' | 'REJECTED';
    readonly decisionNote: string;
    readonly nowIso: string;
    readonly requireDifferentApprover?: boolean;
  }): Promise<Result<{ readonly record: ApprovalRequestRecord; readonly grant?: HumanApprovalGrant }>> {
    const roleCheck = evaluateActionRoles(args.approverToken, ['visra_operator', 'admin']);
    if (!roleCheck.ok) return roleCheck;
    const approver = args.approverToken!;

    if (approver.actorId.startsWith('agent:')) {
      return err('FORBIDDEN', 'Agent principals cannot approve or reject approval requests');
    }

    const client = await this.writePool.connect();
    try {
      await client.query('BEGIN');
      const locked = await client.query<ApprovalDbRow>(
        `SELECT * FROM "visra_approval_requests" WHERE "approval_id" = $1 FOR UPDATE`,
        [args.approvalId],
      );
      const row = locked.rows[0];
      if (!row) {
        await client.query('ROLLBACK');
        return err('TARGET_NOT_FOUND', `Approval "${args.approvalId}" not found`);
      }
      const policy = this.policies.getPolicy(row.entity_type, approver);
      if (!evaluatePredicateOnRow(policy, approver, row.visibility_markings)) {
        await client.query('ROLLBACK');
        return err('TARGET_NOT_FOUND', `Approval "${args.approvalId}" not found`);
      }
      if (row.status !== 'PENDING') {
        await client.query('ROLLBACK');
        return err('INVALID_PARAMS', `Approval "${args.approvalId}" is already ${row.status}`);
      }
      const expMs = Date.parse(iso(row.expires_at));
      const nowMs = Date.parse(args.nowIso);
      if (Number.isNaN(nowMs) || expMs <= nowMs) {
        await client.query(
          `UPDATE "visra_approval_requests" SET "status" = 'EXPIRED', "decided_at" = $2 WHERE "approval_id" = $1`,
          [args.approvalId, args.nowIso],
        );
        await client.query('COMMIT');
        return err('TOKEN_EXPIRED', `Approval "${args.approvalId}" has expired`);
      }
      const requireFourEyes = args.requireDifferentApprover ?? true;
      if (requireFourEyes && approver.actorId === row.requested_by) {
        await client.query('ROLLBACK');
        return err('FORBIDDEN', 'Self-approval forbidden (requester must differ from approver)');
      }

      const updated = await client.query<ApprovalDbRow>(
        `UPDATE "visra_approval_requests"
         SET "status" = $2, "decided_by" = $3, "decision_note" = $4, "decided_at" = $5
         WHERE "approval_id" = $1
         RETURNING *`,
        [args.approvalId, args.decision, approver.actorId, args.decisionNote || null, args.nowIso],
      );
      await client.query(
        `INSERT INTO "visra_audit_log" (
           "audit_id", "action_id", "event_type", "action_type",
           "entity_type", "entity_id", "actor_id", "caller_chain",
           "outcome_state", "error_code", "detail_json", "visibility_markings", "recorded_at"
         ) VALUES ($1,NULL,$2,$3,$4,$5,$6,$7::jsonb,$8,NULL,$9::jsonb,$10::jsonb,$11)`,
        [
          `aud_${randomUUID()}`,
          args.decision === 'APPROVED' ? 'approval_approved' : 'approval_rejected',
          row.action_name,
          row.entity_type,
          row.entity_id,
          approver.actorId,
          JSON.stringify(approver.callerChain),
          args.decision === 'APPROVED' ? 'APPLIED' : 'REJECTED',
          JSON.stringify({ approvalId: args.approvalId, planHash: row.plan_hash, decisionNote: args.decisionNote }),
          JSON.stringify(row.visibility_markings),
          args.nowIso,
        ],
      );
      await client.query('COMMIT');

      const record = mapRow(updated.rows[0]!);
      if (args.decision === 'APPROVED') {
        return ok({
          record,
          grant: {
            approverActorId: approver.actorId,
            approvedPlanHash: record.planHash,
            approvedAtIso: args.nowIso,
            expiresAtIso: record.expiresAtIso,
          },
        });
      }
      return ok({ record });
    } catch (e) {
      await client.query('ROLLBACK');
      return err('INVALID_PARAMS', e instanceof Error ? e.message : String(e));
    } finally {
      client.release();
    }
  }

  /**
   * Loads an APPROVED grant strictly matching visibility and TTL (used when caller passes `approvalId`).
   */
  public async getApprovedGrant(
    approvalId: string,
    token: DelegatedToken,
    nowIso: string,
  ): Promise<Result<HumanApprovalGrant>> {
    const res = await this.readOnlyPool.query<ApprovalDbRow>(
      `SELECT * FROM "visra_approval_requests" WHERE "approval_id" = $1 LIMIT 1`,
      [approvalId],
    );
    const row = res.rows[0];
    if (!row) return err('TARGET_NOT_FOUND', `Approval "${approvalId}" not found`);
    const policy = this.policies.getPolicy(row.entity_type, token);
    if (!evaluatePredicateOnRow(policy, token, row.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `Approval "${approvalId}" not found`);
    }
    if (row.status !== 'APPROVED' || !row.decided_by) {
      return err('HUMAN_APPROVAL_REQUIRED', `Approval "${approvalId}" is "${row.status}", not APPROVED`);
    }
    const expIso = iso(row.expires_at);
    if (Date.parse(expIso) <= Date.parse(nowIso)) {
      return err('TOKEN_EXPIRED', `Approval "${approvalId}" has expired`);
    }
    return ok({
      approverActorId: row.decided_by,
      approvedPlanHash: row.plan_hash,
      approvedAtIso: iso(row.decided_at),
      expiresAtIso: expIso,
    });
  }
}
