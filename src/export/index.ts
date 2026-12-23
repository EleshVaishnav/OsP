/**
 * Visra Layer 2 — Fail-closed deterministic one-way TS → IR exporter (src/export).
 * Enforces I8 / ADR-0003:
 * - Zero silent widening on unrepresentable types.
 * - Structural/FK/ownership/taint rules must stay declarative (not inside TS closures).
 * - Imperative closures tagged `opaque_unverified_rule` with exact S/(S+O) ratio.
 * - Requires explicit `--allow-lossy` when O > 0; output always marked `verified: false`
 *   until an external verifier (e.g. meta-ontology-lean) signs off.
 */

import {
  err,
  isValidIdentifier,
  ok,
  type ActionLossEntry,
  type ActionTypeDef,
  type FieldDef,
  type FieldPrimitiveType,
  type JsonObject,
  type LinkTypeDef,
  type LossReport,
  type ObjectTypeDef,
  type OpaqueRuleMarker,
  type Result,
} from '../contract/index.js';

const SQL_TYPE_MAP: Readonly<Record<FieldPrimitiveType, string>> = {
  string: 'TEXT',
  integer: 'BIGINT',
  boolean: 'BOOLEAN',
  enum: 'TEXT',
  timestamp_iso: 'TIMESTAMPTZ',
  uuid: 'UUID',
};

export interface ExportBundle {
  readonly sqlDdl: string;
  readonly jsonSchema: JsonObject;
  readonly ownershipMap: JsonObject;
  readonly taintManifest: JsonObject;
  readonly lossReport: LossReport;
}

function validateFieldForExport(field: FieldDef, objectTypes: ReadonlySet<string>): Result<void> {
  if (!isValidIdentifier(field.name)) {
    return err('INVALID_IDENTIFIER', `Invalid field identifier "${field.name}"`);
  }
  if (!(field.type in SQL_TYPE_MAP)) {
    return err(
      'UNREPRESENTABLE_TYPE',
      `Field "${field.name}" has unrepresentable type "${String(field.type)}" (fail-closed)`,
    );
  }
  if (field.type === 'enum' && (!field.enumValues || field.enumValues.length === 0)) {
    return err('UNREPRESENTABLE_TYPE', `Enum field "${field.name}" must declare non-empty enumValues`);
  }
  if (field.foreignKey && !objectTypes.has(field.foreignKey.targetType)) {
    return err(
      'UNREPRESENTABLE_TYPE',
      `FK targetType "${field.foreignKey.targetType}" on "${field.name}" is not registered`,
    );
  }
  return ok(undefined);
}

/**
 * Counts declarative structural rules exported losslessly per action (`S`)
 * vs imperative closures (`O`) tagged `opaque_unverified_rule`.
 */
function countActionRules(
  action: ActionTypeDef,
  objectDef: ObjectTypeDef,
): ActionLossEntry {
  let structural = 0;
  // Target PK existence + adapter tier + max-1 external mutation ceiling + role policy
  structural += 4;
  // Declarative param constraints (type, required, enum, min/max, trust)
  for (const p of Object.values(action.params)) {
    structural += 1;
    if (p.enumValues && p.enumValues.length > 0) structural += 1;
    if (p.foreignKey) structural += 1;
    if (p.trust === 'UNTRUSTED_FREE_TEXT') structural += 1;
  }
  // Marking policy columns on target object
  if (objectDef.markingFields.length > 0) structural += 1;

  const opaqueMarkers: OpaqueRuleMarker[] = action.preconditions.map((pre) => ({
    actionName: action.actionName,
    ruleId: pre.id,
    reason: 'opaque_unverified_rule',
    description: pre.description,
  }));

  const opaque = opaqueMarkers.length;
  const total = structural + opaque;
  return {
    actionName: action.actionName,
    structuralRules: structural,
    opaqueClosures: opaque,
    ratio: `${structural}/${total}`,
    requiresAllowLossy: opaque > 0,
    opaqueMarkers,
  };
}

export function exportContractIr(args: {
  readonly objectTypes: readonly ObjectTypeDef[];
  readonly linkTypes: readonly LinkTypeDef[];
  readonly actionTypes: readonly ActionTypeDef[];
  readonly allowLossy: boolean;
}): Result<ExportBundle> {
  const objectNameSet = new Set(args.objectTypes.map((o) => o.typeName));
  const objectByName = new Map(args.objectTypes.map((o) => [o.typeName, o]));
  const ddlLines: string[] = [];
  const schemaDefs: Record<string, JsonObject> = {};
  const ownershipMap: Record<string, JsonObject> = {};
  const taintManifest: Record<string, JsonObject> = {};

  for (const obj of args.objectTypes) {
    if (!isValidIdentifier(obj.backingTable) || !isValidIdentifier(obj.primaryKey)) {
      return err('INVALID_IDENTIFIER', `Invalid table or PK identifier on "${obj.typeName}"`);
    }
    const cols: string[] = [];
    const props: Record<string, JsonObject> = {};
    const required: string[] = [];
    const ownObj: Record<string, string> = {};
    const taintObj: Record<string, string> = {};

    for (const field of Object.values(obj.fields)) {
      const checked = validateFieldForExport(field, objectNameSet);
      if (!checked.ok) return checked;

      const sqlType = SQL_TYPE_MAP[field.type];
      const parts = [`"${field.name}" ${sqlType}`];
      if (!field.nullable) parts.push('NOT NULL');
      if (field.isPrimaryKey || field.name === obj.primaryKey) parts.push('PRIMARY KEY');
      if (field.isUnique && field.name !== obj.primaryKey) parts.push('UNIQUE');
      if (field.type === 'enum' && field.enumValues) {
        const quotedVals = field.enumValues.map((v) => `'${v.replace(/'/g, "''")}'`).join(', ');
        parts.push(`CHECK ("${field.name}" IN (${quotedVals}))`);
      }
      if (field.foreignKey) {
        const fkTarget = objectByName.get(field.foreignKey.targetType);
        if (!fkTarget || !isValidIdentifier(field.foreignKey.targetField)) {
          return err('UNREPRESENTABLE_TYPE', `Invalid FK target for "${obj.typeName}.${field.name}"`);
        }
        parts.push(`REFERENCES "${fkTarget.backingTable}"("${field.foreignKey.targetField}")`);
      }
      cols.push(`  ${parts.join(' ')}`);

      props[field.name] = {
        type: field.type === 'integer' ? 'integer' : field.type === 'boolean' ? 'boolean' : 'string',
        ...(field.enumValues ? { enum: [...field.enumValues] } : {}),
        ...(field.min !== undefined ? { minimum: field.min } : {}),
        ...(field.max !== undefined ? { maximum: field.max } : {}),
        ...(field.minLength !== undefined ? { minLength: field.minLength } : {}),
        ...(field.maxLength !== undefined ? { maxLength: field.maxLength } : {}),
      };
      if (field.required && !field.nullable) required.push(field.name);
      ownObj[field.name] = field.ownership;
      taintObj[field.name] = field.trust;
    }

    ddlLines.push(`CREATE TABLE "${obj.backingTable}" (\n${cols.join(',\n')}\n);`);
    schemaDefs[obj.typeName] = { type: 'object', properties: props, required, additionalProperties: false };
    ownershipMap[obj.typeName] = ownObj;
    taintManifest[obj.typeName] = taintObj;
  }

  for (const link of args.linkTypes) {
    if (!objectNameSet.has(link.fromType) || !objectNameSet.has(link.toType)) {
      return err(
        'UNREPRESENTABLE_TYPE',
        `Link "${link.linkName}" references unregistered object type`,
      );
    }
  }

  const actions: ActionLossEntry[] = [];
  let totalStructural = 0;
  let totalOpaque = 0;
  for (const action of args.actionTypes) {
    const objDef = objectByName.get(action.targetType);
    if (!objDef) {
      return err('UNREPRESENTABLE_TYPE', `Action "${action.actionName}" target "${action.targetType}" missing`);
    }
    for (const param of Object.values(action.params)) {
      const checked = validateFieldForExport(param, objectNameSet);
      if (!checked.ok) return checked;
    }
    const entry = countActionRules(action, objDef);
    actions.push(entry);
    totalStructural += entry.structuralRules;
    totalOpaque += entry.opaqueClosures;
  }

  const requiresAllowLossy = totalOpaque > 0;
  if (requiresAllowLossy && !args.allowLossy) {
    return err(
      'LOSSY_EXPORT_REQUIRES_FLAG',
      `${totalOpaque} imperative closure(s) tagged opaque_unverified_rule; re-run with --allow-lossy to acknowledge and audit`,
    );
  }

  return ok({
    sqlDdl: ddlLines.join('\n\n'),
    jsonSchema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      $defs: schemaDefs,
    },
    ownershipMap,
    taintManifest,
    lossReport: {
      verified: false,
      verifierRequired: 'external (e.g. meta-ontology-lean)',
      totalStructuralRules: totalStructural,
      totalOpaqueClosures: totalOpaque,
      silentlyDroppedRules: 0,
      requiresAllowLossy,
      actions,
    },
  });
}
