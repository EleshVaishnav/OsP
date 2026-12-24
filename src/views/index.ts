/**
 * Visra v0.6.0 — Persistent Saved Views Store (src/views/index.ts).
 * Stores reusable Explorer filters & Analytics chart configurations in PostgreSQL,
 * strictly visibility-scoped per principal markings (I4) with real DELETE (I8).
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
  evaluatePredicateOnRow,
  type DelegatedToken,
  type VisibilityPolicyRegistry,
} from '../policy/index.js';
import type { SqlClientLike } from '../ledger/pg-store.js';

export type SavedViewKind = 'explorer' | 'analytics';

export interface SavedViewRecord {
  readonly viewId: string;
  readonly name: string;
  readonly kind: SavedViewKind;
  readonly config: JsonObject;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly createdBy: string;
  readonly createdAtIso: string;
}

interface SavedViewRow {
  view_id: string;
  name: string;
  kind: SavedViewKind;
  config_json: JsonObject;
  visibility_markings: Readonly<Record<string, JsonValue>>;
  created_by: string;
  created_at: string | Date;
}

function mapView(r: SavedViewRow): SavedViewRecord {
  return {
    viewId: r.view_id,
    name: r.name,
    kind: r.kind,
    config: r.config_json,
    visibilityMarkings: r.visibility_markings,
    createdBy: r.created_by,
    createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
  };
}

export class PgSavedViewsStore {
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

  private canSee(
    token: DelegatedToken,
    markings: Readonly<Record<string, JsonValue>>,
  ): boolean {
    const viewPolicy = this.policies.getPolicy('SavedView', token);
    if (viewPolicy) {
      return evaluatePredicateOnRow(viewPolicy, token, markings);
    }
    const entries = Object.entries(markings);
    if (entries.length === 0) {
      return token.roles.includes('admin') || token.roles.includes('visra_operator');
    }
    return entries.every(([k, v]) => token.attributes[k] !== undefined && token.attributes[k] === v);
  }

  public async createView(args: {
    readonly name: string;
    readonly kind: SavedViewKind;
    readonly config: JsonObject;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<SavedViewRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const name = args.name.trim();
    if (!name || name.length > 80) {
      return err('INVALID_PARAMS', 'View name must be between 1 and 80 characters');
    }
    if (args.kind !== 'explorer' && args.kind !== 'analytics') {
      return err('INVALID_PARAMS', 'kind must be "explorer" or "analytics"');
    }
    let cleanConfig: JsonObject;
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanConfig = assertStorableJson(args.config) as JsonObject;
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    if (!this.canSee(args.token, cleanMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for saved view markings');
    }
    const viewId = `view_${randomUUID()}`;
    const res = await this.writePool.query<SavedViewRow>(
      `INSERT INTO "visra_saved_views"
         ("view_id", "name", "kind", "config_json", "visibility_markings", "created_by")
       VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6)
       RETURNING *`,
      [viewId, name, args.kind, JSON.stringify(cleanConfig), JSON.stringify(cleanMarkings), args.token.actorId],
    );
    const saved = res.rows[0];
    if (!saved) return err('INVALID_PARAMS', 'Failed to save view');
    return ok(mapView(saved));
  }

  public async listViews(
    token: DelegatedToken | undefined,
    kind?: SavedViewKind,
    limit = 50,
  ): Promise<readonly SavedViewRecord[]> {
    if (!token) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = kind
      ? await this.readOnlyPool.query<SavedViewRow>(
          `SELECT * FROM "visra_saved_views" WHERE "kind" = $1 ORDER BY "created_at" DESC LIMIT $2`,
          [kind, safeLimit],
        )
      : await this.readOnlyPool.query<SavedViewRow>(
          `SELECT * FROM "visra_saved_views" ORDER BY "created_at" DESC LIMIT $1`,
          [safeLimit],
        );
    return res.rows.filter((r) => this.canSee(token, r.visibility_markings)).map(mapView);
  }

  public async deleteView(args: {
    readonly viewId: string;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<{ readonly deleted: true }>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const existingRes = await this.readOnlyPool.query<SavedViewRow>(
      `SELECT * FROM "visra_saved_views" WHERE "view_id" = $1 LIMIT 1`,
      [args.viewId],
    );
    const existing = existingRes.rows[0];
    if (!existing || !this.canSee(args.token, existing.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `View "${args.viewId}" not found`);
    }
    const delRes = await this.writePool.query(
      `DELETE FROM "visra_saved_views" WHERE "view_id" = $1`,
      [args.viewId],
    );
    if ((delRes.rowCount ?? 0) === 0) {
      return err('TARGET_NOT_FOUND', `View "${args.viewId}" not found`);
    }
    return ok({ deleted: true });
  }
}
