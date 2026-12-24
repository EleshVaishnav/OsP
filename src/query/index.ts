/**
 * Visra Layer 3 — Bounded Read & SQL Safety (src/query).
 * Enforces I4: pre-pagination visibility pushdown, strict identifier allowlisting,
 * mandatory result caps (anti-operational-ontology full-table MCP dump),
 * and static SQL pitfall checks (anti-Ontic V2/V6).
 */

import {
  err,
  isValidIdentifier,
  ok,
  type JsonPrimitive,
  type ObjectTypeDef,
  type Result,
} from '../contract/index.js';
import {
  compilePredicateToSql,
  type DelegatedToken,
  type PredicateExpr,
} from '../policy/index.js';

export const DEFAULT_QUERY_LIMIT = 50;
export const MAX_QUERY_LIMIT = 100;

export type FilterOperator = 'eq' | 'neq' | 'gt' | 'gte' | 'lt' | 'lte' | 'in' | 'is_null';

export interface FieldFilter {
  readonly field: string;
  readonly op: FilterOperator;
  readonly value?: JsonPrimitive | readonly JsonPrimitive[];
}

export interface BoundedSearchRequest {
  readonly filters: readonly FieldFilter[];
  readonly limit?: number;
  readonly cursorPk?: string;
  readonly orderBy?: string;
  readonly direction?: 'asc' | 'desc';
  readonly includePendingLockHint?: boolean;
}

export interface BuiltBoundedQuery {
  readonly sql: string;
  readonly countSql: string;
  readonly params: readonly JsonPrimitive[];
  readonly countParams: readonly JsonPrimitive[];
  readonly appliedLimit: number;
}

export const MAX_AGGREGATE_BUCKETS = 25;

export interface BoundedAggregateResult {
  readonly sql: string;
  readonly totalSql: string;
  readonly params: readonly JsonPrimitive[];
  readonly totalParams: readonly JsonPrimitive[];
  readonly groupByField: string;
}

/**
 * Visibility-scoped GROUP BY COUNT aggregation (I4: visibility compiled FIRST before grouping).
 * Missing token/policy compiles to FALSE so unauthorized rows are never counted.
 */
export function buildBoundedAggregateSql(
  objectDef: ObjectTypeDef,
  visibilityPolicy: PredicateExpr | undefined,
  token: DelegatedToken | undefined,
  groupByField: string,
  maxBuckets = MAX_AGGREGATE_BUCKETS,
): Result<BoundedAggregateResult> {
  if (!isValidIdentifier(objectDef.backingTable)) {
    return err('INVALID_IDENTIFIER', `Invalid backingTable "${objectDef.backingTable}"`);
  }
  const allowedCols = new Set(Object.keys(objectDef.fields));
  if (!isValidIdentifier(groupByField) || !allowedCols.has(groupByField)) {
    return err('INVALID_IDENTIFIER', `groupBy field "${groupByField}" is not allowlisted`);
  }
  if (!Number.isInteger(maxBuckets) || maxBuckets < 1 || maxBuckets > MAX_AGGREGATE_BUCKETS) {
    return err('QUERY_LIMIT_EXCEEDED', `maxBuckets must be between 1 and ${MAX_AGGREGATE_BUCKETS}`);
  }
  const vis = compilePredicateToSql(visibilityPolicy, token, allowedCols, 1);
  if (!vis.ok) return vis;
  const totalParams = [...vis.value.params];
  const params = [...vis.value.params, maxBuckets];
  const limitPlaceholder = `$${params.length}`;
  const quotedCol = `"${groupByField}"`;
  return ok({
    sql: `SELECT COALESCE(${quotedCol}::text, '(null)') AS "bucket", COUNT(*) AS "count" FROM "${objectDef.backingTable}" WHERE (${vis.value.sql}) GROUP BY ${quotedCol} ORDER BY COUNT(*) DESC, "bucket" ASC LIMIT ${limitPlaceholder}`,
    totalSql: `SELECT COUNT(*) AS "total_count" FROM "${objectDef.backingTable}" WHERE (${vis.value.sql})`,
    params,
    totalParams,
    groupByField,
  });
}

export function buildBoundedSelectSql(
  objectDef: ObjectTypeDef,
  visibilityPolicy: PredicateExpr | undefined,
  token: DelegatedToken | undefined,
  req: BoundedSearchRequest,
): Result<BuiltBoundedQuery> {
  if (!isValidIdentifier(objectDef.backingTable)) {
    return err('INVALID_IDENTIFIER', `Invalid backingTable "${objectDef.backingTable}"`);
  }
  const allowedCols = new Set(Object.keys(objectDef.fields));
  if (!allowedCols.has(objectDef.primaryKey)) {
    return err('INVALID_IDENTIFIER', `Primary key "${objectDef.primaryKey}" not declared in fields`);
  }

  const requestedLimit = req.limit ?? DEFAULT_QUERY_LIMIT;
  if (!Number.isInteger(requestedLimit) || requestedLimit < 1 || requestedLimit > MAX_QUERY_LIMIT) {
    return err(
      'QUERY_LIMIT_EXCEEDED',
      `Query limit must be an integer between 1 and ${MAX_QUERY_LIMIT}`,
    );
  }

  const orderCol = req.orderBy ?? objectDef.primaryKey;
  if (!isValidIdentifier(orderCol) || !allowedCols.has(orderCol)) {
    return err('INVALID_IDENTIFIER', `orderBy column "${orderCol}" is not allowlisted`);
  }
  const dir = req.direction === 'desc' ? 'DESC' : 'ASC';

  // Step 1: compile visibility predicate FIRST — missing token/policy compiles to FALSE (fail-closed, I4).
  const vis = compilePredicateToSql(visibilityPolicy, token, allowedCols, 1);
  if (!vis.ok) return vis;

  const whereClauses: string[] = [`(${vis.value.sql})`];
  const params: JsonPrimitive[] = [...vis.value.params];
  let idx = params.length + 1;

  const bind = (value: JsonPrimitive): string => {
    params.push(value);
    const placeholder = `$${idx}`;
    idx += 1;
    return placeholder;
  };

  // Step 2: append allowlisted parameterized filters (zero f-string concatenation).
  for (const f of req.filters) {
    if (!isValidIdentifier(f.field) || !allowedCols.has(f.field)) {
      return err('INVALID_IDENTIFIER', `Filter field "${f.field}" is not allowlisted`);
    }
    const quoted = `"${f.field}"`;
    switch (f.op) {
      case 'is_null':
        whereClauses.push(f.value === false ? `${quoted} IS NOT NULL` : `${quoted} IS NULL`);
        break;
      case 'in': {
        if (!Array.isArray(f.value) || f.value.length === 0) {
          whereClauses.push('FALSE');
          break;
        }
        const placeholders = (f.value as readonly JsonPrimitive[]).map((v) => bind(v));
        whereClauses.push(`${quoted} IN (${placeholders.join(', ')})`);
        break;
      }
      case 'eq':
      case 'neq':
      case 'gt':
      case 'gte':
      case 'lt':
      case 'lte': {
        if (f.value === undefined || Array.isArray(f.value)) {
          return err('INVALID_PARAMS', `Filter "${f.field}" (${f.op}) requires scalar value`);
        }
        const opMap = { eq: '=', neq: '<>', gt: '>', gte: '>=', lt: '<', lte: '<=' } as const;
        whereClauses.push(`${quoted} ${opMap[f.op]} ${bind(f.value as JsonPrimitive)}`);
        break;
      }
    }
  }

  const countParams = [...params];
  const countWhere = whereClauses.join(' AND ');

  if (req.cursorPk !== undefined) {
    const cursorOp = dir === 'DESC' ? '<' : '>';
    whereClauses.push(`"${objectDef.primaryKey}" ${cursorOp} ${bind(req.cursorPk)}`);
  }

  const selectCols = Array.from(allowedCols)
    .sort()
    .map((c) => `t."${c}"`);

  // pending_lock hint is attached ONLY to rows that already pass visibility (prevents A4 existence leak!).
  if (req.includePendingLockHint) {
    selectCols.push(
      `EXISTS (SELECT 1 FROM "visra_entity_fences" f WHERE f."entity_type" = ${bind(objectDef.typeName)} AND f."entity_id" = t."${objectDef.primaryKey}") AS "pending_lock"`,
    );
  }

  // Fetch limit + 1 to compute hasMore without leaking hidden rows.
  const limitParam = bind(requestedLimit + 1);
  const fullWhere = whereClauses.join(' AND ');

  return ok({
    sql: `SELECT ${selectCols.join(', ')} FROM "${objectDef.backingTable}" t WHERE ${fullWhere} ORDER BY t."${orderCol}" ${dir} LIMIT ${limitParam}`,
    countSql: `SELECT COUNT(*) AS "total_count" FROM "${objectDef.backingTable}" t WHERE ${countWhere}`,
    params,
    countParams,
    appliedLimit: requestedLimit,
  });
}

/**
 * Lightweight static SQL pitfall checker targeting the exact failure classes
 * documented in gogoymh/auto-ontology-mcp (nullable NOT IN, semicolon stacking, missing LIMIT).
 */
export function checkSqlPitfalls(sql: string, knownNullableSubqueryCols: ReadonlySet<string>): Result<void> {
  const normalized = sql.trim();
  if (!normalized) {
    return err('SQL_PITFALL_REJECTED', 'Empty SQL rejected');
  }
  if (/;[\s\S]*\S/.test(normalized)) {
    return err('SQL_PITFALL_REJECTED', 'Stacked multi-statement SQL rejected');
  }
  const notInMatch = normalized.match(/\bNOT\s+IN\s*\(\s*SELECT\s+([a-zA-Z_][a-zA-Z0-9_]*)\b/i);
  if (notInMatch && notInMatch[1] && knownNullableSubqueryCols.has(notInMatch[1])) {
    return err(
      'SQL_PITFALL_REJECTED',
      `Nullable NOT IN on "${notInMatch[1]}" silently returns 0 rows when NULL exists; use NOT EXISTS`,
    );
  }
  if (/^\s*SELECT\b/i.test(normalized) && !/\bLIMIT\b/i.test(normalized) && !/\bCOUNT\s*\(/i.test(normalized)) {
    return err('SQL_PITFALL_REJECTED', 'Unbounded SELECT without LIMIT rejected');
  }
  return ok(undefined);
}
