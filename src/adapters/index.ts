/**
 * Visra Layer 5 — Capability-declared Adapter Boundary (src/adapters).
 * Enforces I2 (adapter tier honesty), I3 (max 1 external mutation per action),
 * I5 (separate read-only probe credential), and I8 (no silent no-op success).
 */

import {
  err,
  ok,
  type AdapterWriteTier,
  type JsonValue,
  type ProposedEffect,
  type Result,
} from '../contract/index.js';

export type ExternalWriteOutcome =
  | { readonly status: 'acked'; readonly remoteVersion?: string; readonly correlationId?: string }
  | { readonly status: 'refused'; readonly code: string; readonly message: string }
  | { readonly status: 'drift_conflict'; readonly message: string }
  | { readonly status: 'transient_error'; readonly message: string }
  | { readonly status: 'timeout'; readonly message: string };

export type ReadOnlyProbeOutcome =
  | { readonly status: 'correlation_present'; readonly remoteVersion?: string }
  | { readonly status: 'correlation_absent_final'; readonly remoteVersion?: string }
  | { readonly status: 'correlation_mismatch_overwritten'; readonly observedCorrelationId: string }
  | { readonly status: 'ambiguous_or_error'; readonly message: string };

export type ExternalMutationEffect = Extract<
  ProposedEffect,
  { kind: 'modify_source' | 'create_source' }
>;

export interface WritebackRequest {
  readonly actionId: string;
  readonly idempotencyKey: string;
  readonly correlationId: string;
  readonly effect: ExternalMutationEffect;
  readonly expectedRemoteVersion?: string;
}

export interface AdapterSpec {
  readonly adapterName: string;
  readonly tier: AdapterWriteTier;
  readonly supportsNativeCas: boolean;
  /** Required when tier === 'reconcilable_read_after_write' (I2). */
  readonly correlationTokenField?: string;
  /** Separate read-only credential identifier verified distinct from write credential (I5). */
  readonly readOnlyCredentialRef?: string;
  readonly writeCredentialRef?: string;
  /** Executes at most ONE external mutation (I3). */
  readonly applyExternalMutation?: (req: WritebackRequest) => Promise<ExternalWriteOutcome>;
  /** Strictly read-only status probe used by the reconciler (I5). */
  readonly readOnlyProbe?: (args: {
    readonly entityType: string;
    readonly entityId: string;
    readonly correlationId: string;
  }) => Promise<ReadOnlyProbeOutcome>;
}

/**
 * Validates adapter declarations fail-closed before registration (I2 / I5).
 */
export function validateAdapterRegistration(spec: AdapterSpec): Result<AdapterSpec> {
  if (!spec.adapterName.trim()) {
    return err('INVALID_PARAMS', 'Adapter name is required');
  }
  if (spec.tier === 'local_only') {
    return ok(spec);
  }
  if (!spec.applyExternalMutation) {
    return err(
      'NO_WRITEBACK_ADAPTER',
      `Adapter "${spec.adapterName}" (${spec.tier}) must implement applyExternalMutation`,
    );
  }
  if (spec.tier === 'reconcilable_read_after_write') {
    if (!spec.correlationTokenField?.trim()) {
      return err(
        'CORRELATION_TOKEN_REQUIRED',
        `Adapter "${spec.adapterName}" claims reconcilable_read_after_write without correlationTokenField (plain field equality is unsafe)`,
      );
    }
    if (!spec.readOnlyProbe) {
      return err(
        'NO_WRITEBACK_ADAPTER',
        `Adapter "${spec.adapterName}" claims reconcilable_read_after_write without readOnlyProbe`,
      );
    }
    if (
      !spec.readOnlyCredentialRef ||
      !spec.writeCredentialRef ||
      spec.readOnlyCredentialRef === spec.writeCredentialRef
    ) {
      return err(
        'UNAUTHORIZED',
        `Adapter "${spec.adapterName}" must declare distinct readOnlyCredentialRef and writeCredentialRef (I5)`,
      );
    }
  }
  return ok(spec);
}

/**
 * Enforces I3 (max 1 external mutation per action) and I8 (no fake delete_link success).
 */
export function validatePlanEffects(
  effects: readonly ProposedEffect[],
  actionTier: AdapterWriteTier,
): Result<{
  readonly localOverlays: readonly Extract<ProposedEffect, { kind: 'modify_overlay' }>[];
  readonly externalOp: ExternalMutationEffect | undefined;
}> {
  const localOverlays: Extract<ProposedEffect, { kind: 'modify_overlay' }>[] = [];
  const externalOps: ExternalMutationEffect[] = [];

  for (const eff of effects) {
    if (eff.kind === 'delete_link') {
      // Anti-foundry-ontology-open rule (I8): never return success on an unimplemented effect.
      return err(
        'UNIMPLEMENTED_EFFECT',
        `Effect "delete_link" on "${eff.linkName}" is not implemented (refusing silent no-op)`,
      );
    }
    if (eff.kind === 'modify_overlay') {
      localOverlays.push(eff);
    } else {
      externalOps.push(eff);
    }
  }

  if (externalOps.length > 1) {
    return err(
      'MULTIPLE_EXTERNAL_MUTATIONS_FORBIDDEN',
      `Action proposed ${externalOps.length} external mutations; Visra caps at 1 per action (I3)`,
    );
  }
  if (externalOps.length === 1 && actionTier === 'local_only') {
    return err(
      'UNDECLARED_SOURCE_WRITE',
      'Action declared local_only but proposed an external source mutation',
    );
  }
  if (externalOps.length === 0 && actionTier !== 'local_only') {
    return err(
      'MISDECLARED_WRITEBACK',
      `Action declared tier "${actionTier}" but proposed zero external mutations`,
    );
  }
  // Explicitly enforce no mixed source + overlay mutations inside one call unless local overlay
  // is purely ontology-owned bookkeeping handled by the journal.
  if (externalOps.length === 1 && localOverlays.length > 0) {
    const target = externalOps[0];
    if (target) {
      for (const ov of localOverlays) {
        if (ov.entityType === target.entityType && ov.entityId === target.entityId) {
          const overlaps = Object.keys(ov.changes).some((k) =>
            target.kind === 'modify_source'
              ? Object.prototype.hasOwnProperty.call(target.changes, k)
              : Object.prototype.hasOwnProperty.call(target.data, k),
          );
          if (overlaps) {
            return err('MIXED_AUTHORITY', 'Overlay and external write target the same property');
          }
        }
      }
    }
  }

  return ok({
    localOverlays,
    externalOp: externalOps[0],
  });
}

export function extractTargetFieldChanges(
  changes: Readonly<Record<string, JsonValue>>,
  allowedFields: ReadonlySet<string>,
  expectedOwnership: 'source_backed' | 'ontology_owned',
  fieldOwnership: Readonly<Record<string, string>>,
): Result<void> {
  for (const fieldName of Object.keys(changes)) {
    if (!allowedFields.has(fieldName)) {
      return err('INVALID_PARAMS', `Unknown field "${fieldName}" in edit plan`);
    }
    const actual = fieldOwnership[fieldName];
    if (actual !== expectedOwnership) {
      return err(
        actual === 'source_backed' ? 'UNDECLARED_SOURCE_WRITE' : 'MIXED_AUTHORITY',
        `Field "${fieldName}" has ownership "${actual ?? 'unknown'}", expected "${expectedOwnership}"`,
      );
    }
  }
  return ok(undefined);
}
