/**
 * Real Postgres Zone 1 Staging Buffer (src/staging/pg-staging.ts).
 * Persists untrusted AI/document extraction candidates into `visra_staging_candidates`
 * with opaque immutable stagingId, mutable candidate_type (OpenCTI #17437 fix),
 * mandatory provenance_quote, and visibility-scoped reads (I4 / I7).
 */

import { randomUUID } from 'node:crypto';
import {
  assertStorableJson,
  err,
  ok,
  type JsonObject,
  type ObjectTypeDef,
  type Result,
} from '../contract/index.js';
import { evaluatePredicateOnRow, type DelegatedToken, type VisibilityPolicyRegistry } from '../policy/index.js';
import { InMemoryStagingStore, type StagingCandidate } from './index.js';

export interface StagingSqlClient {
  query<T = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<{ readonly rows: readonly T[]; readonly rowCount: number | null }>;
}

interface StagingDbRow {
  staging_id: string;
  candidate_type: string;
  payload_json: JsonObject;
  provenance_quote: string;
  source_uri: string;
  visibility_markings: JsonObject;
  promoted_entity_pk: string | null;
  promoted_at: string | Date | null;
  promoted_by: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

function iso(v: string | Date | null): string | undefined {
  if (!v) return undefined;
  return v instanceof Date ? v.toISOString() : String(v);
}

function mapRow(r: StagingDbRow): StagingCandidate {
  const promotedAtIso = iso(r.promoted_at);
  return {
    stagingId: r.staging_id,
    candidateType: r.candidate_type,
    payload: r.payload_json,
    provenanceQuote: r.provenance_quote,
    sourceUri: r.source_uri,
    visibilityMarkings: r.visibility_markings,
    ...(r.promoted_entity_pk ? { promotedEntityPk: r.promoted_entity_pk } : {}),
    ...(promotedAtIso ? { promotedAtIso } : {}),
    ...(r.promoted_by ? { promotedBy: r.promoted_by } : {}),
    createdAtIso: iso(r.created_at) ?? '',
    updatedAtIso: iso(r.updated_at) ?? '',
  };
}

export class PgStagingStore {
  private readonly writePool: StagingSqlClient;
  private readonly readOnlyPool: StagingSqlClient;
  private readonly policies: VisibilityPolicyRegistry;
  private readonly validator = new InMemoryStagingStore();

  constructor(args: {
    readonly writePool: StagingSqlClient;
    readonly readOnlyPool: StagingSqlClient;
    readonly policies: VisibilityPolicyRegistry;
  }) {
    this.writePool = args.writePool;
    this.readOnlyPool = args.readOnlyPool;
    this.policies = args.policies;
  }

  public async createCandidate(input: {
    readonly candidateType: string;
    readonly payload: JsonObject;
    readonly provenanceQuote: string;
    readonly sourceUri: string;
    readonly visibilityMarkings: JsonObject;
    readonly nowIso: string;
  }): Promise<Result<StagingCandidate>> {
    if (!input.provenanceQuote.trim()) {
      return err('PROMOTION_INVALID', 'Staging candidate requires non-empty provenanceQuote');
    }
    if (!input.candidateType.trim() || !input.sourceUri.trim()) {
      return err('INVALID_PARAMS', 'candidateType and sourceUri are required');
    }
    let cleanPayload: JsonObject;
    let cleanMarkings: JsonObject;
    try {
      cleanPayload = assertStorableJson(input.payload) as JsonObject;
      cleanMarkings = assertStorableJson(input.visibilityMarkings) as JsonObject;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    const stagingId = `stg_${randomUUID()}`;
    const res = await this.writePool.query<StagingDbRow>(
      `INSERT INTO "visra_staging_candidates" (
         "staging_id", "candidate_type", "payload_json", "provenance_quote",
         "source_uri", "visibility_markings", "created_at", "updated_at"
       ) VALUES ($1,$2,$3::jsonb,$4,$5,$6::jsonb,$7,$7)
       RETURNING *`,
      [
        stagingId,
        input.candidateType,
        JSON.stringify(cleanPayload),
        input.provenanceQuote,
        input.sourceUri,
        JSON.stringify(cleanMarkings),
        input.nowIso,
      ],
    );
    const row = res.rows[0];
    if (!row) {
      return err('PROMOTION_INVALID', 'Staging insert returned no row');
    }
    return ok(mapRow(row));
  }

  /**
   * Free pre-promotion retyping in Postgres (OpenCTI #17437 fix).
   * Visibility-scoped so unauthorized callers receive identical TARGET_NOT_FOUND.
   */
  public async retypeCandidate(args: {
    readonly stagingId: string;
    readonly newCandidateType: string;
    readonly token: DelegatedToken | undefined;
    readonly nowIso: string;
  }): Promise<Result<StagingCandidate>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    if (!args.newCandidateType.trim()) {
      return err('INVALID_PARAMS', 'newCandidateType must be non-empty');
    }
    const existingRes = await this.readOnlyPool.query<StagingDbRow>(
      `SELECT * FROM "visra_staging_candidates" WHERE "staging_id" = $1 LIMIT 1`,
      [args.stagingId],
    );
    const existing = existingRes.rows[0];
    if (!existing) {
      return err('TARGET_NOT_FOUND', `Staging candidate "${args.stagingId}" not found`);
    }
    const policy = this.policies.getPolicy(existing.candidate_type, args.token);
    if (!evaluatePredicateOnRow(policy, args.token, existing.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `Staging candidate "${args.stagingId}" not found`);
    }
    if (existing.promoted_entity_pk) {
      return err(
        'PROMOTION_INVALID',
        'Cannot retype a staging candidate after promotion (use explicit Zone 2 migration)',
      );
    }
    const updatedRes = await this.writePool.query<StagingDbRow>(
      `UPDATE "visra_staging_candidates"
       SET "candidate_type" = $2, "updated_at" = $3
       WHERE "staging_id" = $1 AND "promoted_entity_pk" IS NULL
       RETURNING *`,
      [args.stagingId, args.newCandidateType, args.nowIso],
    );
    const updated = updatedRes.rows[0];
    if (!updated) {
      return err('PROMOTION_INVALID', 'Staging candidate was promoted concurrently');
    }
    return ok(mapRow(updated));
  }

  public validatePromotion(
    candidate: StagingCandidate,
    targetTypeDef: ObjectTypeDef,
    reviewerActorId: string,
    isAgentCaller: boolean,
  ): Result<{ readonly entityPk: string; readonly validatedData: JsonObject }> {
    return this.validator.validatePromotion(candidate, targetTypeDef, reviewerActorId, isAgentCaller);
  }
}
