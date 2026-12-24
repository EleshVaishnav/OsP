/**
 * Visra Stage 2 — Real Postgres Ontology Link Graph & Bounded BFS Traversal (src/ontology/graph.ts).
 * Features:
 *   - Real persistent createLink() and REAL deleteLink() (anti-fake-no-op rule I8).
 *   - Forward & reverse single-hop link traversal.
 *   - Bounded multi-hop BFS traversal (maxDepth <= 4, maxNodes <= 200).
 *   - Visibility-scoped at EVERY hop (unauthorized callers cannot traverse through or detect hidden links, I4).
 */

import {
  assertStorableJson,
  err,
  isValidIdentifier,
  ok,
  type JsonObject,
  type JsonValue,
  type Result,
} from '../contract/index.js';
import {
  evaluatePredicateOnRow,
  type DelegatedToken,
  type VisibilityPolicyRegistry,
} from '../policy/index.js';
import type { SqlClientLike } from '../ledger/pg-store.js';

export const MAX_TRAVERSE_LIMIT = 100;
export const MAX_BFS_DEPTH = 4;
export const MAX_BFS_NODES = 200;

export interface OntologyLinkRecord {
  readonly linkName: string;
  readonly fromType: string;
  readonly fromId: string;
  readonly toType: string;
  readonly toId: string;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly createdBy: string;
  readonly createdAtIso: string;
}

export interface GraphTraversalResult {
  readonly nodes: readonly { readonly entityType: string; readonly entityId: string; readonly depth: number }[];
  readonly edges: readonly {
    readonly linkName: string;
    readonly fromType: string;
    readonly fromId: string;
    readonly toType: string;
    readonly toId: string;
  }[];
  readonly truncated: boolean;
}

interface LinkDbRow {
  link_name: string;
  from_type: string;
  from_id: string;
  to_type: string;
  to_id: string;
  visibility_markings: Readonly<Record<string, JsonValue>>;
  created_by: string;
  created_at: string | Date;
}

function mapLink(r: LinkDbRow): OntologyLinkRecord {
  return {
    linkName: r.link_name,
    fromType: r.from_type,
    fromId: r.from_id,
    toType: r.to_type,
    toId: r.to_id,
    visibilityMarkings: r.visibility_markings,
    createdBy: r.created_by,
    createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
  };
}

export class PgOntologyGraph {
  private readonly writePool: SqlClientLike;
  private readonly readOnlyPool: SqlClientLike;
  private readonly policies: VisibilityPolicyRegistry;

  constructor(args: {
    readonly writePool: SqlClientLike;
    readonly readOnlyPool: SqlClientLike;
    readonly policies: VisibilityPolicyRegistry;
  }) {
    this.writePool = args.writePool;
    this.readOnlyPool = args.readOnlyPool;
    this.policies = args.policies;
  }

  private canSeeLink(token: DelegatedToken, row: LinkDbRow): boolean {
    const fromPolicy = this.policies.getPolicy(row.from_type, token);
    const toPolicy = this.policies.getPolicy(row.to_type, token);
    return (
      evaluatePredicateOnRow(fromPolicy, token, row.visibility_markings) &&
      evaluatePredicateOnRow(toPolicy, token, row.visibility_markings)
    );
  }

  public async createLink(args: {
    readonly linkName: string;
    readonly fromType: string;
    readonly fromId: string;
    readonly toType: string;
    readonly toId: string;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<OntologyLinkRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    if (
      !isValidIdentifier(args.linkName) ||
      !isValidIdentifier(args.fromType) ||
      !isValidIdentifier(args.toType)
    ) {
      return err('INVALID_IDENTIFIER', 'linkName, fromType, and toType must be valid identifiers');
    }
    if (!args.fromId.trim() || !args.toId.trim()) {
      return err('INVALID_PARAMS', 'fromId and toId must be non-empty');
    }
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }

    const fromPolicy = this.policies.getPolicy(args.fromType, args.token);
    const toPolicy = this.policies.getPolicy(args.toType, args.token);
    if (
      !evaluatePredicateOnRow(fromPolicy, args.token, cleanMarkings) ||
      !evaluatePredicateOnRow(toPolicy, args.token, cleanMarkings)
    ) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for link markings');
    }

    const res = await this.writePool.query<LinkDbRow>(
      `INSERT INTO "visra_links" (
         "link_name", "from_type", "from_id", "to_type", "to_id", "visibility_markings", "created_by"
       ) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)
       ON CONFLICT ("link_name","from_type","from_id","to_type","to_id") DO UPDATE
         SET "visibility_markings" = EXCLUDED."visibility_markings"
       RETURNING *`,
      [
        args.linkName,
        args.fromType,
        args.fromId,
        args.toType,
        args.toId,
        JSON.stringify(cleanMarkings),
        args.token.actorId,
      ],
    );
    const row = res.rows[0];
    if (!row) return err('INVALID_PARAMS', 'Failed to persist link');
    return ok(mapLink(row));
  }

  /**
   * Real persistent link deletion (anti-foundry-ontology-open fake no-op rule I8).
   */
  public async deleteLink(args: {
    readonly linkName: string;
    readonly fromType: string;
    readonly fromId: string;
    readonly toType: string;
    readonly toId: string;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<{ readonly deleted: true }>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const existingRes = await this.readOnlyPool.query<LinkDbRow>(
      `SELECT * FROM "visra_links"
       WHERE "link_name" = $1 AND "from_type" = $2 AND "from_id" = $3 AND "to_type" = $4 AND "to_id" = $5
       LIMIT 1`,
      [args.linkName, args.fromType, args.fromId, args.toType, args.toId],
    );
    const existing = existingRes.rows[0];
    if (!existing || !this.canSeeLink(args.token, existing)) {
      return err('TARGET_NOT_FOUND', 'Link not found');
    }
    const delRes = await this.writePool.query(
      `DELETE FROM "visra_links"
       WHERE "link_name" = $1 AND "from_type" = $2 AND "from_id" = $3 AND "to_type" = $4 AND "to_id" = $5`,
      [args.linkName, args.fromType, args.fromId, args.toType, args.toId],
    );
    if ((delRes.rowCount ?? 0) === 0) {
      return err('TARGET_NOT_FOUND', 'Link not found');
    }
    return ok({ deleted: true });
  }

  public async traverseSingleHop(args: {
    readonly entityType: string;
    readonly entityId: string;
    readonly linkName: string;
    readonly direction: 'forward' | 'reverse';
    readonly token: DelegatedToken | undefined;
    readonly limit?: number;
  }): Promise<Result<readonly OntologyLinkRecord[]>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const safeLimit = args.limit ?? 50;
    if (!Number.isInteger(safeLimit) || safeLimit < 1 || safeLimit > MAX_TRAVERSE_LIMIT) {
      return err('QUERY_LIMIT_EXCEEDED', `limit must be between 1 and ${MAX_TRAVERSE_LIMIT}`);
    }
    const fetchCap = 500;
    const sql =
      args.direction === 'forward'
        ? `SELECT * FROM "visra_links" WHERE "from_type" = $1 AND "from_id" = $2 AND "link_name" = $3 ORDER BY "to_type","to_id" LIMIT $4`
        : `SELECT * FROM "visra_links" WHERE "to_type" = $1 AND "to_id" = $2 AND "link_name" = $3 ORDER BY "from_type","from_id" LIMIT $4`;
    const res = await this.readOnlyPool.query<LinkDbRow>(sql, [
      args.entityType,
      args.entityId,
      args.linkName,
      fetchCap,
    ]);
    return ok(
      res.rows
        .filter((r) => this.canSeeLink(args.token!, r))
        .slice(0, safeLimit)
        .map(mapLink),
    );
  }

  /**
   * Bounded multi-hop BFS traversal enforcing visibility markings at EVERY hop (I4).
   */
  public async bfsTraverse(args: {
    readonly startType: string;
    readonly startId: string;
    readonly maxDepth?: number;
    readonly maxNodes?: number;
    readonly allowedLinkNames?: readonly string[];
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<GraphTraversalResult>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const maxDepth = args.maxDepth ?? 2;
    const maxNodes = args.maxNodes ?? 50;
    if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > MAX_BFS_DEPTH) {
      return err('QUERY_LIMIT_EXCEEDED', `maxDepth must be between 1 and ${MAX_BFS_DEPTH}`);
    }
    if (!Number.isInteger(maxNodes) || maxNodes < 1 || maxNodes > MAX_BFS_NODES) {
      return err('QUERY_LIMIT_EXCEEDED', `maxNodes must be between 1 and ${MAX_BFS_NODES}`);
    }

    const linkFilter = args.allowedLinkNames ? new Set(args.allowedLinkNames) : undefined;
    const visited = new Set<string>([`${args.startType}\0${args.startId}`]);
    const nodes: Array<{ entityType: string; entityId: string; depth: number }> = [
      { entityType: args.startType, entityId: args.startId, depth: 0 },
    ];
    const edges: Array<{ linkName: string; fromType: string; fromId: string; toType: string; toId: string }> = [];
    const seenEdges = new Set<string>();
    const queue: Array<{ entityType: string; entityId: string; depth: number }> = [
      { entityType: args.startType, entityId: args.startId, depth: 0 },
    ];
    let truncated = false;

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.depth >= maxDepth) continue;

      const res = await this.readOnlyPool.query<LinkDbRow>(
        `SELECT * FROM "visra_links"
         WHERE ("from_type" = $1 AND "from_id" = $2)
            OR ("to_type" = $1 AND "to_id" = $2)
         LIMIT 200`,
        [current.entityType, current.entityId],
      );

      for (const row of res.rows) {
        if (linkFilter && !linkFilter.has(row.link_name)) continue;
        if (!this.canSeeLink(args.token, row)) continue;

        const edgeKey = `${row.link_name}\0${row.from_type}\0${row.from_id}\0${row.to_type}\0${row.to_id}`;
        if (!seenEdges.has(edgeKey)) {
          seenEdges.add(edgeKey);
          edges.push({
            linkName: row.link_name,
            fromType: row.from_type,
            fromId: row.from_id,
            toType: row.to_type,
            toId: row.to_id,
          });
        }

        const isForward = row.from_type === current.entityType && row.from_id === current.entityId;
        const nextType = isForward ? row.to_type : row.from_type;
        const nextId = isForward ? row.to_id : row.from_id;
        const nextKey = `${nextType}\0${nextId}`;
        if (!visited.has(nextKey)) {
          if (nodes.length >= maxNodes) {
            truncated = true;
            break;
          }
          visited.add(nextKey);
          const nextNode = { entityType: nextType, entityId: nextId, depth: current.depth + 1 };
          nodes.push(nextNode);
          queue.push(nextNode);
        }
      }
      if (truncated) break;
    }

    return ok({ nodes, edges, truncated });
  }
}
