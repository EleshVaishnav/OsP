/**
 * Visra zero-I/O core contracts (src/contract).
 * Rules: NO node:* imports, NO external packages, NO DB/HTTP/LLM access.
 */

export type OwnershipKind = 'source_backed' | 'ontology_owned' | 'derived';

export type FieldTrust = 'TRUSTED_STRUCTURED' | 'UNTRUSTED_FREE_TEXT';

export type FieldPrimitiveType =
  | 'string'
  | 'integer'
  | 'boolean'
  | 'enum'
  | 'timestamp_iso'
  | 'uuid';

export type AdapterWriteTier =
  | 'local_only'
  | 'idempotent'
  | 'reconcilable_read_after_write'
  | 'human_gated_non_idempotent';

export type LedgerState =
  | 'PENDING'
  | 'RETRYING'
  | 'RECONCILING'
  | 'APPLIED'
  | 'ROLLED_BACK'
  | 'ABORTED_EXPIRED'
  | 'UNKNOWN_OUTCOME'
  | 'DRIFT_CONFLICT'
  | 'REJECTED';

export type TaintResolution =
  | 'clean'
  | 'tainted_human_approved'
  | 'tainted_deterministic_override';

export type ActionImpact = 'low' | 'high';

export type RefusalCode =
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'MISSING_POLICY'
  | 'TOKEN_EXPIRED'
  | 'TOKEN_REVOKED'
  | 'TARGET_NOT_FOUND'
  | 'ENTITY_WRITE_FENCED'
  | 'STAGING_OBJECT_NOT_ACTIONABLE'
  | 'INVALID_PARAMS'
  | 'UNSERIALIZABLE_VALUE'
  | 'PRECONDITION_REJECTED'
  | 'UNDECLARED_SOURCE_WRITE'
  | 'MISDECLARED_WRITEBACK'
  | 'MIXED_AUTHORITY'
  | 'MULTIPLE_EXTERNAL_MUTATIONS_FORBIDDEN'
  | 'UNIMPLEMENTED_EFFECT'
  | 'HUMAN_APPROVAL_REQUIRED'
  | 'APPROVAL_PLAN_MISMATCH'
  | 'UNREPRESENTABLE_TYPE'
  | 'UNVERIFIED_TRUST_PROMOTION'
  | 'LOSSY_EXPORT_REQUIRES_FLAG'
  | 'QUERY_LIMIT_EXCEEDED'
  | 'INVALID_IDENTIFIER'
  | 'SQL_PITFALL_REJECTED'
  | 'UNKNOWN_ACTION'
  | 'NO_WRITEBACK_ADAPTER'
  | 'CORRELATION_TOKEN_REQUIRED'
  | 'INVALID_OPERATOR_EVIDENCE'
  | 'PROMOTION_INVALID';

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  readonly [key: string]: JsonValue;
}
export interface JsonArray extends ReadonlyArray<JsonValue> {}

export interface FieldDef {
  readonly name: string;
  readonly type: FieldPrimitiveType;
  readonly ownership: OwnershipKind;
  readonly trust: FieldTrust;
  readonly nullable: boolean;
  readonly required: boolean;
  readonly enumValues?: readonly string[];
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly min?: number;
  readonly max?: number;
  readonly foreignKey?: {
    readonly targetType: string;
    readonly targetField: string;
  };
  readonly isPrimaryKey?: boolean;
  readonly isUnique?: boolean;
  readonly defaultValue?: JsonValue;
}

export interface ObjectTypeDef {
  readonly typeName: string;
  readonly primaryKey: string;
  readonly backingTable: string;
  readonly markingFields: readonly string[];
  readonly fields: Readonly<Record<string, FieldDef>>;
}

export interface LinkTypeDef {
  readonly linkName: string;
  readonly fromType: string;
  readonly toType: string;
  readonly cardinality: 'one_to_one' | 'one_to_many' | 'many_to_one' | 'many_to_many';
  readonly ownership: Exclude<OwnershipKind, 'derived'>;
}

export interface PreconditionRefusal {
  readonly code: RefusalCode;
  readonly message: string;
}

export interface PreconditionInput {
  readonly target: Readonly<Record<string, JsonValue>>;
  readonly params: Readonly<Record<string, JsonValue>>;
  readonly nowIso: string;
}

export interface ActionPrecondition {
  readonly id: string;
  readonly description: string;
  readonly evaluate: (input: PreconditionInput) => PreconditionRefusal | undefined;
}

export type ProposedEffect =
  | {
      readonly kind: 'modify_overlay';
      readonly entityType: string;
      readonly entityId: string;
      readonly changes: Readonly<Record<string, JsonValue>>;
    }
  | {
      readonly kind: 'modify_source';
      readonly entityType: string;
      readonly entityId: string;
      readonly changes: Readonly<Record<string, JsonValue>>;
    }
  | {
      readonly kind: 'create_source';
      readonly entityType: string;
      readonly entityId: string;
      readonly data: Readonly<Record<string, JsonValue>>;
    }
  | {
      readonly kind: 'delete_link';
      readonly linkName: string;
      readonly fromId: string;
      readonly toId: string;
    };

export interface ActionTypeDef {
  readonly actionName: string;
  readonly targetType: string;
  readonly targetParam: string;
  readonly adapterTier: AdapterWriteTier;
  readonly impact: ActionImpact;
  readonly requiredRoles: readonly string[];
  readonly params: Readonly<Record<string, FieldDef>>;
  /**
   * Optional independent deterministic rule over TRUSTED_STRUCTURED fields only.
   * When present and returning true, clears high-impact execution even from a tainted envelope (I6 / T4).
   */
  readonly deterministicClearance?: (
    target: Readonly<Record<string, JsonValue>>,
  ) => boolean;
  /** Pure imperative business preconditions. Structural/FK/ownership/taint rules are forbidden here (ADR-0003). */
  readonly preconditions: readonly ActionPrecondition[];
  readonly planEffects: (input: PreconditionInput) => readonly ProposedEffect[];
}

export interface EntityKey {
  readonly entityType: string;
  readonly entityId: string;
}

export interface VisraError {
  readonly code: RefusalCode;
  readonly message: string;
}

export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: VisraError };

export interface OpaqueRuleMarker {
  readonly actionName: string;
  readonly ruleId: string;
  readonly reason: 'opaque_unverified_rule';
  readonly description: string;
}

export interface ActionLossEntry {
  readonly actionName: string;
  readonly structuralRules: number;
  readonly opaqueClosures: number;
  readonly ratio: string;
  readonly requiresAllowLossy: boolean;
  readonly opaqueMarkers: readonly OpaqueRuleMarker[];
}

export interface LossReport {
  readonly verified: false;
  readonly verifierRequired: 'external (e.g. meta-ontology-lean)';
  readonly totalStructuralRules: number;
  readonly totalOpaqueClosures: number;
  readonly silentlyDroppedRules: 0;
  readonly requiresAllowLossy: boolean;
  readonly actions: readonly ActionLossEntry[];
}

export const IDENTIFIER_PATTERN = /^[a-zA-Z][a-zA-Z0-9_]*$/;

export function isValidIdentifier(value: string): boolean {
  return IDENTIFIER_PATTERN.test(value);
}

/**
 * Canonical lexicographic ordering for local multi-row overlay locks (prevents AB-BA deadlocks).
 */
export function canonicalLockKeyOrder(keys: readonly EntityKey[]): EntityKey[] {
  const seen = new Set<string>();
  const unique: EntityKey[] = [];
  for (const key of keys) {
    const encoded = `${key.entityType}\0${key.entityId}`;
    if (!seen.has(encoded)) {
      seen.add(encoded);
      unique.push(key);
    }
  }
  unique.sort((a, b) => {
    const byType = a.entityType < b.entityType ? -1 : a.entityType > b.entityType ? 1 : 0;
    if (byType !== 0) return byType;
    return a.entityId < b.entityId ? -1 : a.entityId > b.entityId ? 1 : 0;
  });
  return unique;
}

/**
 * Guards against JS/JSON round-trip drift: rejects NaN, Infinity, -0, undefined,
 * BigInt, Date, Map, Set, functions, and class instances at any depth (ADR-0001).
 */
export function assertStorableJson(value: unknown, path = '$'): JsonValue {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Object.is(value, -0)) {
      throw new Error(`UNSERIALIZABLE_VALUE at ${path}: non-finite or -0 number`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    const out: JsonValue[] = [];
    for (let i = 0; i < value.length; i += 1) {
      out.push(assertStorableJson(value[i], `${path}[${i}]`));
    }
    return out;
  }
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value) as object | null;
    if (proto !== Object.prototype && proto !== null) {
      throw new Error(`UNSERIALIZABLE_VALUE at ${path}: class instance or built-in object rejected`);
    }
    const record = value as Record<string, unknown>;
    const out: Record<string, JsonValue> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry === undefined) {
        throw new Error(`UNSERIALIZABLE_VALUE at ${path}.${key}: undefined rejected`);
      }
      out[key] = assertStorableJson(entry, `${path}.${key}`);
    }
    return out;
  }
  throw new Error(`UNSERIALIZABLE_VALUE at ${path}: unsupported type ${typeof value}`);
}

export function canonicalJsonStringify(value: JsonValue): string {
  const normalized = assertStorableJson(value);
  return JSON.stringify(normalized);
}

export function ok<T>(value: T): Result<T> {
  return { ok: true, value };
}

export function err<T = never>(code: RefusalCode, message: string): Result<T> {
  return { ok: false, error: { code, message } };
}
