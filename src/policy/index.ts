/**
 * Visra Layer 1 — Fail-closed policy & SQL-predicate compiler (src/policy).
 * Zero OPA daemon in v1 (ADR-0002). Missing identity/role/policy always denies (I4).
 */

import {
  err,
  isValidIdentifier,
  ok,
  type JsonPrimitive,
  type Result,
} from '../contract/index.js';

export interface DelegatedToken {
  readonly tokenId: string;
  readonly actorId: string;
  readonly callerChain: readonly string[];
  readonly roles: readonly string[];
  readonly attributes: Readonly<Record<string, string>>;
  readonly expiresAtIso: string;
}

export interface CompiledSqlPredicate {
  readonly sql: string;
  readonly params: readonly JsonPrimitive[];
}

export type PredicateExpr =
  | { readonly kind: 'always_deny' }
  | { readonly kind: 'always_allow_explicit' }
  | { readonly kind: 'eq_attr'; readonly column: string; readonly principalAttr: string }
  | { readonly kind: 'eq_literal'; readonly column: string; readonly value: JsonPrimitive }
  | { readonly kind: 'in_principal_set'; readonly column: string; readonly values: readonly JsonPrimitive[] }
  | { readonly kind: 'and'; readonly clauses: readonly PredicateExpr[] }
  | { readonly kind: 'or'; readonly clauses: readonly PredicateExpr[] }
  | { readonly kind: 'not'; readonly clause: PredicateExpr };

export interface RevocationLookup {
  isRevoked(tokenId: string): Promise<boolean>;
}

export interface VisibilityPolicyRegistry {
  getPolicy(typeName: string, token: DelegatedToken): PredicateExpr | undefined;
}

export function validatePrincipalToken(
  token: DelegatedToken | undefined,
): Result<DelegatedToken> {
  if (!token) {
    return err('UNAUTHORIZED', 'Missing verified principal token (fail-closed)');
  }
  if (!token.tokenId.trim() || !token.actorId.trim()) {
    return err('UNAUTHORIZED', 'Empty tokenId or actorId rejected');
  }
  if (token.callerChain.length === 0) {
    return err('UNAUTHORIZED', 'callerChain must contain at least one principal');
  }
  if (Number.isNaN(Date.parse(token.expiresAtIso))) {
    return err('UNAUTHORIZED', 'Invalid token expiresAtIso timestamp');
  }
  return ok(token);
}

/**
 * Re-verifies TTL and revocation immediately before external dispatch or retry (I5).
 */
export async function verifyTokenForDispatch(
  token: DelegatedToken,
  nowIso: string,
  revocation: RevocationLookup,
): Promise<Result<void>> {
  const valid = validatePrincipalToken(token);
  if (!valid.ok) return valid;

  const nowMs = Date.parse(nowIso);
  const expMs = Date.parse(token.expiresAtIso);
  if (Number.isNaN(nowMs) || expMs <= nowMs) {
    return err('TOKEN_EXPIRED', `Token ${token.tokenId} expired at ${token.expiresAtIso}`);
  }
  if (await revocation.isRevoked(token.tokenId)) {
    return err('TOKEN_REVOKED', `Token ${token.tokenId} has been revoked`);
  }
  return ok(undefined);
}

export function evaluateActionRoles(
  token: DelegatedToken | undefined,
  requiredRoles: readonly string[],
): Result<void> {
  const valid = validatePrincipalToken(token);
  if (!valid.ok) return valid;

  if (requiredRoles.length === 0) {
    return err('MISSING_POLICY', 'Action declares no requiredRoles (fail-closed)');
  }
  const hasRole = requiredRoles.some((role) => valid.value.roles.includes(role));
  if (!hasRole) {
    return err('FORBIDDEN', 'Principal lacks required role for action');
  }
  return ok(undefined);
}

function quoteIdent(ident: string, allowedColumns: ReadonlySet<string>): Result<string> {
  if (!isValidIdentifier(ident) || !allowedColumns.has(ident)) {
    return err('INVALID_IDENTIFIER', `Column identifier "${ident}" is not allowlisted`);
  }
  return ok(`"${ident}"`);
}

/**
 * Compiles a visibility PredicateExpr into parameterized SQL ($1, $2, ...).
 * Missing/empty/unmatched policy always compiles to FALSE (fail-closed).
 */
export function compilePredicateToSql(
  expr: PredicateExpr | undefined,
  token: DelegatedToken | undefined,
  allowedColumns: ReadonlySet<string>,
  startParamIndex = 1,
): Result<CompiledSqlPredicate> {
  if (!token || !expr) {
    return ok({ sql: 'FALSE', params: [] });
  }
  const params: JsonPrimitive[] = [];
  let nextIdx = startParamIndex;

  const bind = (val: JsonPrimitive): string => {
    params.push(val);
    const placeholder = `$${nextIdx}`;
    nextIdx += 1;
    return placeholder;
  };

  const render = (node: PredicateExpr): Result<string> => {
    switch (node.kind) {
      case 'always_deny':
        return ok('FALSE');
      case 'always_allow_explicit':
        return ok('TRUE');
      case 'eq_literal': {
        const col = quoteIdent(node.column, allowedColumns);
        if (!col.ok) return col;
        if (node.value === null) {
          return ok(`${col.value} IS NULL`);
        }
        return ok(`${col.value} = ${bind(node.value)}`);
      }
      case 'eq_attr': {
        const col = quoteIdent(node.column, allowedColumns);
        if (!col.ok) return col;
        const attrVal = token.attributes[node.principalAttr];
        if (attrVal === undefined) {
          // Missing principal attribute denies row instead of widening!
          return ok('FALSE');
        }
        return ok(`${col.value} = ${bind(attrVal)}`);
      }
      case 'in_principal_set': {
        const col = quoteIdent(node.column, allowedColumns);
        if (!col.ok) return col;
        if (node.values.length === 0) {
          return ok('FALSE');
        }
        const placeholders = node.values.map((v) => bind(v));
        return ok(`${col.value} IN (${placeholders.join(', ')})`);
      }
      case 'and': {
        if (node.clauses.length === 0) return ok('FALSE');
        const parts: string[] = [];
        for (const c of node.clauses) {
          const r = render(c);
          if (!r.ok) return r;
          parts.push(`(${r.value})`);
        }
        return ok(parts.join(' AND '));
      }
      case 'or': {
        if (node.clauses.length === 0) return ok('FALSE');
        const parts: string[] = [];
        for (const c of node.clauses) {
          const r = render(c);
          if (!r.ok) return r;
          parts.push(`(${r.value})`);
        }
        return ok(parts.join(' OR '));
      }
      case 'not': {
        const inner = render(node.clause);
        if (!inner.ok) return inner;
        return ok(`NOT (${inner.value})`);
      }
    }
  };

  const rendered = render(expr);
  if (!rendered.ok) return rendered;
  return ok({ sql: rendered.value, params });
}

/**
 * In-memory predicate evaluator matching compilePredicateToSql semantics
 * (used for marking checks on audit rows, staging rows, and tests).
 */
export function evaluatePredicateOnRow(
  expr: PredicateExpr | undefined,
  token: DelegatedToken | undefined,
  row: Readonly<Record<string, unknown>>,
): boolean {
  if (!token || !expr) return false;
  switch (expr.kind) {
    case 'always_deny':
      return false;
    case 'always_allow_explicit':
      return true;
    case 'eq_literal':
      return row[expr.column] === expr.value;
    case 'eq_attr': {
      const attrVal = token.attributes[expr.principalAttr];
      if (attrVal === undefined) return false;
      return row[expr.column] === attrVal;
    }
    case 'in_principal_set':
      return expr.values.includes(row[expr.column] as JsonPrimitive);
    case 'and':
      return expr.clauses.length > 0 && expr.clauses.every((c) => evaluatePredicateOnRow(c, token, row));
    case 'or':
      return expr.clauses.length > 0 && expr.clauses.some((c) => evaluatePredicateOnRow(c, token, row));
    case 'not':
      return !evaluatePredicateOnRow(expr.clause, token, row);
  }
}
