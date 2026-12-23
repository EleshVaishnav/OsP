/**
 * Visra Layer 2 — Zone 1 Staging Buffer (src/staging).
 * Fixes OpenCTI #17437 without degenerating into an EAV store (I7):
 * opaque immutable stagingId + mutable candidateType + mandatory provenanceQuote.
 * Zero FKs and zero executable actions allowed on staging objects (T8).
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
import type { FieldDef } from '../contract/index.js';

export interface StagingCandidate {
  readonly stagingId: string;
  readonly candidateType: string;
  readonly payload: JsonObject;
  readonly provenanceQuote: string;
  readonly sourceUri: string;
  readonly visibilityMarkings: JsonObject;
  readonly promotedEntityPk?: string;
  readonly promotedAtIso?: string;
  readonly promotedBy?: string;
  readonly createdAtIso: string;
  readonly updatedAtIso: string;
}

export interface StagingStore {
  createCandidate(input: {
    readonly candidateType: string;
    readonly payload: JsonObject;
    readonly provenanceQuote: string;
    readonly sourceUri: string;
    readonly visibilityMarkings: JsonObject;
    readonly nowIso: string;
  }): Result<StagingCandidate>;
  retypeCandidate(
    stagingId: string,
    newCandidateType: string,
    nowIso: string,
  ): Result<StagingCandidate>;
  assertNotActionable(entityZone: 'staging' | 'production'): Result<void>;
  validatePromotion(
    candidate: StagingCandidate,
    targetTypeDef: ObjectTypeDef,
    reviewerActorId: string,
    isAgentCaller: boolean,
  ): Result<{ readonly entityPk: string; readonly validatedData: JsonObject }>;
}

function checkFieldValue(fieldDef: FieldDef, value: unknown): string | undefined {
  if (value === undefined || value === null) {
    if (fieldDef.required && !fieldDef.nullable) {
      return `missing required field "${fieldDef.name}"`;
    }
    return undefined;
  }
  switch (fieldDef.type) {
    case 'string':
    case 'timestamp_iso':
    case 'uuid':
      if (typeof value !== 'string') return `field "${fieldDef.name}" must be string`;
      if (fieldDef.minLength !== undefined && value.length < fieldDef.minLength) {
        return `field "${fieldDef.name}" shorter than minLength ${fieldDef.minLength}`;
      }
      if (fieldDef.maxLength !== undefined && value.length > fieldDef.maxLength) {
        return `field "${fieldDef.name}" exceeds maxLength ${fieldDef.maxLength}`;
      }
      return undefined;
    case 'integer':
      if (typeof value !== 'number' || !Number.isInteger(value)) {
        return `field "${fieldDef.name}" must be integer`;
      }
      if (fieldDef.min !== undefined && value < fieldDef.min) {
        return `field "${fieldDef.name}" below min ${fieldDef.min}`;
      }
      if (fieldDef.max !== undefined && value > fieldDef.max) {
        return `field "${fieldDef.name}" above max ${fieldDef.max}`;
      }
      return undefined;
    case 'boolean':
      if (typeof value !== 'boolean') return `field "${fieldDef.name}" must be boolean`;
      return undefined;
    case 'enum':
      if (typeof value !== 'string' || !fieldDef.enumValues?.includes(value)) {
        return `field "${fieldDef.name}" not in enum [${fieldDef.enumValues?.join(', ') ?? ''}]`;
      }
      return undefined;
  }
}

export class InMemoryStagingStore implements StagingStore {
  private readonly items = new Map<string, StagingCandidate>();

  public createCandidate(input: {
    readonly candidateType: string;
    readonly payload: JsonObject;
    readonly provenanceQuote: string;
    readonly sourceUri: string;
    readonly visibilityMarkings: JsonObject;
    readonly nowIso: string;
  }): Result<StagingCandidate> {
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
    const candidate: StagingCandidate = {
      stagingId: `stg_${randomUUID()}`,
      candidateType: input.candidateType,
      payload: cleanPayload,
      provenanceQuote: input.provenanceQuote,
      sourceUri: input.sourceUri,
      visibilityMarkings: cleanMarkings,
      createdAtIso: input.nowIso,
      updatedAtIso: input.nowIso,
    };
    this.items.set(candidate.stagingId, candidate);
    return ok(candidate);
  }

  /**
   * Free retyping before promotion — solves OpenCTI #17437 because stagingId never encodes type.
   */
  public retypeCandidate(
    stagingId: string,
    newCandidateType: string,
    nowIso: string,
  ): Result<StagingCandidate> {
    const existing = this.items.get(stagingId);
    if (!existing) {
      return err('TARGET_NOT_FOUND', `Staging candidate "${stagingId}" not found`);
    }
    if (existing.promotedEntityPk) {
      return err(
        'PROMOTION_INVALID',
        'Cannot retype a staging candidate after promotion (use explicit Zone 2 migration)',
      );
    }
    if (!newCandidateType.trim()) {
      return err('INVALID_PARAMS', 'newCandidateType must be non-empty');
    }
    const updated: StagingCandidate = {
      ...existing,
      candidateType: newCandidateType,
      updatedAtIso: nowIso,
    };
    this.items.set(stagingId, updated);
    return ok(updated);
  }

  public assertNotActionable(entityZone: 'staging' | 'production'): Result<void> {
    if (entityZone === 'staging') {
      return err(
        'STAGING_OBJECT_NOT_ACTIONABLE',
        'Actions cannot execute on Zone 1 staging candidates (I7)',
      );
    }
    return ok(undefined);
  }

  public validatePromotion(
    candidate: StagingCandidate,
    targetTypeDef: ObjectTypeDef,
    reviewerActorId: string,
    isAgentCaller: boolean,
  ): Result<{ readonly entityPk: string; readonly validatedData: JsonObject }> {
    if (isAgentCaller) {
      return err('HUMAN_APPROVAL_REQUIRED', 'Promotion from staging to production requires a human actor');
    }
    if (!reviewerActorId.trim()) {
      return err('UNAUTHORIZED', 'Promotion requires verified reviewerActorId');
    }
    if (!candidate.provenanceQuote.trim()) {
      return err('PROMOTION_INVALID', 'Missing provenance quote');
    }
    const errors: string[] = [];
    const out: Record<string, JsonObject[string]> = {};
    for (const [name, fieldDef] of Object.entries(targetTypeDef.fields)) {
      const value = candidate.payload[name];
      const msg = checkFieldValue(fieldDef, value);
      if (msg) {
        errors.push(msg);
      } else if (value !== undefined) {
        out[name] = value;
      }
    }
    if (errors.length > 0) {
      return err('PROMOTION_INVALID', errors.join('; '));
    }
    const pkVal = out[targetTypeDef.primaryKey];
    if (typeof pkVal !== 'string' || !pkVal.trim()) {
      return err('PROMOTION_INVALID', `Primary key "${targetTypeDef.primaryKey}" must be a non-empty string`);
    }
    return ok({ entityPk: pkVal, validatedData: out });
  }

  public get(stagingId: string): StagingCandidate | undefined {
    return this.items.get(stagingId);
  }
}
