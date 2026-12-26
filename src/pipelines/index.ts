/**
 * Visra Stage 2 — Safe Data Connectors, Declarative SQL Pipelines & Lineage Engine (src/pipelines/index.ts).
 * Zero exec()/eval(), zero f-string value interpolation, SSRF-guarded REST ingestion,
 * strict read-only SELECT/WITH pipeline validation, atomic Postgres materialization,
 * and upstream->downstream lineage DAG tracking.
 */

import { randomUUID } from 'node:crypto';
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
import { checkSqlPitfalls } from '../query/index.js';
import {
  fetchS3ObjectText,
  parseNdjsonRecords,
  type ObjectDataFormat,
  type S3ConnectorConfig,
} from '../storage/s3.js';
import type { SqlClientLike, TxPoolLike } from '../ledger/pg-store.js';

export interface DatasetRecord {
  readonly datasetId: string;
  readonly sourceId: string | null;
  readonly name: string;
  readonly backingTable: string;
  readonly schema: readonly string[];
  readonly rowCount: number;
  readonly version: number;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly updatedAtIso: string;
}

export interface PipelineRecord {
  readonly pipelineId: string;
  readonly name: string;
  readonly inputDatasets: readonly string[];
  readonly outputDatasetName: string;
  readonly outputTable: string;
  readonly selectSql: string;
  readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
  readonly createdBy: string;
}

export interface PipelineRunRecord {
  readonly runId: string;
  readonly pipelineId: string;
  readonly status: 'RUNNING' | 'SUCCEEDED' | 'FAILED';
  readonly rowsWritten: number;
  readonly errorMessage: string | null;
  readonly triggeredBy: string;
  readonly startedAtIso: string;
  readonly finishedAtIso: string | null;
}

export interface LineageGraph {
  readonly nodes: readonly { readonly id: string; readonly kind: string }[];
  readonly edges: readonly {
    readonly upstreamKind: string;
    readonly upstreamId: string;
    readonly downstreamKind: string;
    readonly downstreamId: string;
    readonly relation: string;
  }[];
}

const BANNED_PIPELINE_KEYWORDS =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|COPY|GRANT|REVOKE|EXECUTE|CALL|DO|VACUUM|SET|RESET|LOCK|PREPARE|DEALLOCATE|pg_read_file|pg_write_file|pg_execute_server_program|pg_sleep|dblink|pg_catalog|information_schema|pg_stat|set_config|current_setting|lo_import|lo_export)\b/i;

const MAX_DATASET_COLUMNS = 200;
const MAX_DATASET_ROWS = 50_000;

function sanitizeSlug(raw: string): Result<string> {
  const slug = raw.trim().toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
  if (!slug || !/^[a-z][a-z0-9_]{0,48}$/.test(slug)) {
    return err('INVALID_IDENTIFIER', `Invalid dataset/table slug derived from "${raw}"`);
  }
  return ok(slug);
}

/**
 * RFC-4180 CSV parser (handles quoted fields, escaped quotes, embedded commas/newlines).
 */
export function parseCsvRecords(csvText: string): Result<{ headers: string[]; rows: string[][] }> {
  const clean = csvText.replace(/^\uFEFF/, '');
  const records: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (clean[i + 1] === '\n') i += 1;
      row.push(field);
      records.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      records.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (inQuotes) {
    return err('INVALID_PARAMS', 'Unterminated quote in CSV input');
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    records.push(row);
  }
  const nonEmpty = records.filter((r) => !(r.length === 1 && r[0] === ''));
  if (nonEmpty.length === 0) {
    return err('INVALID_PARAMS', 'CSV input contains no header row');
  }
  const rawHeaders = nonEmpty[0]!;
  const headers: string[] = [];
  const seen = new Set<string>();
  for (const h of rawHeaders) {
    const slug = sanitizeSlug(h);
    if (!slug.ok) return slug;
    if (seen.has(slug.value)) {
      return err('INVALID_IDENTIFIER', `Duplicate CSV column "${slug.value}"`);
    }
    seen.add(slug.value);
    headers.push(slug.value);
  }
  const dataRows = nonEmpty.slice(1);
  for (let i = 0; i < dataRows.length; i += 1) {
    if (dataRows[i]!.length !== headers.length) {
      return err(
        'INVALID_PARAMS',
        `CSV row ${i + 2} has ${dataRows[i]!.length} columns; expected ${headers.length}`,
      );
    }
  }
  return ok({ headers, rows: dataRows });
}

/**
 * Validates that a pipeline SQL statement is strictly read-only SELECT/WITH
 * referencing ONLY explicitly allowlisted input backing tables.
 */
export function validateSafePipelineSql(
  sql: string,
  allowedTables: ReadonlySet<string>,
): Result<string> {
  const trimmed = sql.trim().replace(/;$/, '').trim();
  const pitfall = checkSqlPitfalls(`${trimmed} LIMIT 1`, new Set());
  if (!pitfall.ok) return pitfall;

  if (!/^(SELECT|WITH)\b/i.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'Pipeline SQL must start with SELECT or WITH');
  }
  if (trimmed.includes(';')) {
    return err('SQL_PITFALL_REJECTED', 'Semicolons are forbidden inside pipeline SQL');
  }
  if (/--|\/\*/.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'SQL comments are forbidden inside pipeline SQL');
  }
  if (BANNED_PIPELINE_KEYWORDS.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'Pipeline SQL contains forbidden DDL/DML or system function');
  }
  if (/\b(?:FROM|JOIN)\s+"?[a-zA-Z_][a-zA-Z0-9_]*"?\s*\./i.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'Schema-qualified table references are forbidden inside pipeline SQL');
  }
  if (/\bFROM\s+"?[a-zA-Z_][a-zA-Z0-9_]*"?(?:\s+(?:AS\s+)?"?[a-zA-Z_][a-zA-Z0-9_]*"?)?\s*,/i.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'Implicit comma-joins are forbidden; use explicit JOIN syntax');
  }

  // Extract referenced FROM / JOIN table identifiers and verify each is allowlisted.
  const refRegex = /\b(?:FROM|JOIN)\s+"?([a-zA-Z_][a-zA-Z0-9_]*)"?/gi;
  let refsFound = 0;
  for (const match of trimmed.matchAll(refRegex)) {
    const tbl = match[1];
    if (!tbl || !isValidIdentifier(tbl)) {
      return err('INVALID_IDENTIFIER', `Invalid table reference "${tbl ?? ''}"`);
    }
    if (!allowedTables.has(tbl)) {
      return err('FORBIDDEN', `Pipeline SQL references non-allowlisted table "${tbl}"`);
    }
    refsFound += 1;
  }
  if (refsFound === 0) {
    return err('SQL_PITFALL_REJECTED', 'Pipeline SQL must reference at least one declared input dataset table');
  }
  return ok(trimmed);
}

export class PgPipelineEngine {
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

  /**
   * Fail-closed marking check (I4):
   * Uses explicit Dataset policy when registered; otherwise requires every marking key
   * to match principal attributes (and empty markings require admin/visra_operator).
   */
  private canSeeMarkings(
    token: DelegatedToken,
    markings: Readonly<Record<string, JsonValue>>,
  ): boolean {
    const dsPolicy = this.policies.getPolicy('Dataset', token);
    if (dsPolicy) {
      return evaluatePredicateOnRow(dsPolicy, token, markings);
    }
    const entries = Object.entries(markings);
    if (entries.length === 0) {
      return token.roles.includes('admin') || token.roles.includes('visra_operator');
    }
    return entries.every(([k, v]) => token.attributes[k] !== undefined && token.attributes[k] === v);
  }

  private async upsertLineage(
    client: SqlClientLike,
    upstreamKind: 'source' | 'dataset' | 'pipeline',
    upstreamId: string,
    downstreamKind: 'dataset' | 'pipeline' | 'object_type',
    downstreamId: string,
    relation: string,
  ): Promise<void> {
    await client.query(
      `INSERT INTO "visra_lineage_edges"
         ("edge_id", "upstream_kind", "upstream_id", "downstream_kind", "downstream_id", "relation")
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT ("upstream_kind","upstream_id","downstream_kind","downstream_id","relation") DO NOTHING`,
      [`lin_${randomUUID()}`, upstreamKind, upstreamId, downstreamKind, downstreamId, relation],
    );
  }

  private async materializeRowsTx(args: {
    readonly sourceId: string;
    readonly sourceName: string;
    readonly sourceKind: 'csv' | 'rest_json' | 'postgres' | 's3';
    readonly sourceConfig: JsonObject;
    readonly datasetName: string;
    readonly headers: readonly string[];
    readonly rows: readonly (readonly (string | number | boolean | null)[])[];
    readonly visibilityMarkings: Readonly<Record<string, JsonValue>>;
    readonly token: DelegatedToken;
  }): Promise<Result<DatasetRecord>> {
    if (args.headers.length === 0 || args.headers.length > MAX_DATASET_COLUMNS) {
      return err('INVALID_PARAMS', `Dataset column count must be between 1 and ${MAX_DATASET_COLUMNS}`);
    }
    if (args.rows.length > MAX_DATASET_ROWS) {
      return err('QUERY_LIMIT_EXCEEDED', `Dataset row count exceeds limit of ${MAX_DATASET_ROWS}`);
    }
    if (!this.canSeeMarkings(args.token, args.visibilityMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for dataset markings');
    }
    const slugRes = sanitizeSlug(args.datasetName);
    if (!slugRes.ok) return slugRes;
    const backingTable = `ds_${slugRes.value}`;
    const tempTable = `tmp_${slugRes.value}_${randomUUID().replace(/-/g, '').slice(0, 8)}`;

    const client = await this.writePool.connect();
    try {
      await client.query('BEGIN');
      // Prevent cross-tenant dataset overwrite or backing_table slug collision.
      const existingRes = await client.query<{
        name: string;
        visibility_markings: Readonly<Record<string, JsonValue>>;
      }>(
        `SELECT "name", "visibility_markings" FROM "visra_datasets"
         WHERE "name" = $1 OR "backing_table" = $2
         FOR UPDATE`,
        [args.datasetName, backingTable],
      );
      for (const existing of existingRes.rows) {
        if (!this.canSeeMarkings(args.token, existing.visibility_markings)) {
          await client.query('ROLLBACK');
          return err('FORBIDDEN', 'Caller lacks visibility permission to replace existing dataset');
        }
        if (existing.name !== args.datasetName) {
          await client.query('ROLLBACK');
          return err(
            'INVALID_IDENTIFIER',
            `Backing table "${backingTable}" is already owned by dataset "${existing.name}"`,
          );
        }
      }

      await client.query(
        `INSERT INTO "visra_data_sources" ("source_id", "name", "kind", "config_json", "visibility_markings", "created_by")
         VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6)
         ON CONFLICT ("source_id") DO NOTHING`,
        [
          args.sourceId,
          args.sourceName,
          args.sourceKind,
          JSON.stringify(args.sourceConfig),
          JSON.stringify(args.visibilityMarkings),
          args.token.actorId,
        ],
      );

      // Build temp table using strictly validated column identifiers.
      const colDefs = args.headers.map((h) => `"${h}" TEXT`).join(', ');
      await client.query(`CREATE TABLE "${tempTable}" (${colDefs})`);
      const quotedCols = args.headers.map((h) => `"${h}"`).join(', ');
      const placeholders = args.headers.map((_, i) => `$${i + 1}`).join(', ');
      for (const r of args.rows) {
        await client.query(
          `INSERT INTO "${tempTable}" (${quotedCols}) VALUES (${placeholders})`,
          r.map((v) => (v === null || v === undefined ? null : String(v))),
        );
      }

      // Atomic swap into backingTable.
      await client.query(`DROP TABLE IF EXISTS "${backingTable}"`);
      await client.query(`ALTER TABLE "${tempTable}" RENAME TO "${backingTable}"`);
      // Grant SELECT to visra_ro if role exists (silent savepoint if single-role dev).
      await client.query(`SAVEPOINT grant_ro`);
      try {
        await client.query(`GRANT SELECT ON "${backingTable}" TO visra_ro`);
        await client.query(`RELEASE SAVEPOINT grant_ro`);
      } catch {
        await client.query(`ROLLBACK TO SAVEPOINT grant_ro`);
      }

      const dsId = `ds_${randomUUID()}`;
      const dsRes = await client.query<{
        dataset_id: string;
        source_id: string | null;
        name: string;
        backing_table: string;
        schema_json: readonly string[];
        row_count: number;
        version: number;
        visibility_markings: Readonly<Record<string, JsonValue>>;
        updated_at: string | Date;
      }>(
        `INSERT INTO "visra_datasets"
           ("dataset_id", "source_id", "name", "backing_table", "schema_json", "row_count", "version", "visibility_markings")
         VALUES ($1,$2,$3,$4,$5::jsonb,$6,1,$7::jsonb)
         ON CONFLICT ("name") DO UPDATE
           SET "source_id" = EXCLUDED."source_id",
               "backing_table" = EXCLUDED."backing_table",
               "schema_json" = EXCLUDED."schema_json",
               "row_count" = EXCLUDED."row_count",
               "version" = "visra_datasets"."version" + 1,
               "visibility_markings" = EXCLUDED."visibility_markings",
               "updated_at" = NOW()
         RETURNING *`,
        [
          dsId,
          args.sourceId,
          args.datasetName,
          backingTable,
          JSON.stringify(args.headers),
          args.rows.length,
          JSON.stringify(args.visibilityMarkings),
        ],
      );
      const saved = dsRes.rows[0]!;
      await this.upsertLineage(client, 'source', args.sourceId, 'dataset', saved.dataset_id, 'ingests');
      await client.query('COMMIT');

      return ok({
        datasetId: saved.dataset_id,
        sourceId: saved.source_id,
        name: saved.name,
        backingTable: saved.backing_table,
        schema: saved.schema_json,
        rowCount: saved.row_count,
        version: saved.version,
        visibilityMarkings: saved.visibility_markings,
        updatedAtIso:
          saved.updated_at instanceof Date ? saved.updated_at.toISOString() : String(saved.updated_at),
      });
    } catch (e) {
      await client.query('ROLLBACK');
      return err('INVALID_PARAMS', e instanceof Error ? e.message : String(e));
    } finally {
      client.release();
    }
  }

  public async ingestCsv(args: {
    readonly datasetName: string;
    readonly csvText: string;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<DatasetRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const parsed = parseCsvRecords(args.csvText);
    if (!parsed.ok) return parsed;
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    return this.materializeRowsTx({
      sourceId: `src_csv_${args.datasetName}`,
      sourceName: `csv:${args.datasetName}`,
      sourceKind: 'csv',
      sourceConfig: { columns: parsed.value.headers },
      datasetName: args.datasetName,
      headers: parsed.value.headers,
      rows: parsed.value.rows,
      visibilityMarkings: cleanMarkings,
      token: args.token,
    });
  }

  /**
   * SSRF-guarded REST JSON array connector (explicit allowedOrigins required, redirects rejected).
   */
  public async ingestRestJson(args: {
    readonly datasetName: string;
    readonly url: string;
    readonly allowedOrigins: readonly string[];
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
    readonly timeoutMs?: number;
  }): Promise<Result<DatasetRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    if (!this.canSeeMarkings(args.token, cleanMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for dataset markings');
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(args.url);
    } catch {
      return err('INVALID_PARAMS', `Invalid connector URL "${args.url}"`);
    }
    if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
      return err('FORBIDDEN', `Unsupported URL protocol "${parsedUrl.protocol}"`);
    }
    if (!args.allowedOrigins.includes(parsedUrl.origin)) {
      return err('FORBIDDEN', `Origin "${parsedUrl.origin}" is outside allowedOrigins`);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), args.timeoutMs ?? 5000);
    let body: unknown;
    try {
      const res = await fetch(parsedUrl.toString(), { signal: controller.signal, redirect: 'error' });
      if (!res.ok) return err('INVALID_PARAMS', `REST connector returned HTTP ${res.status}`);
      body = await res.json();
    } catch (e) {
      return err('INVALID_PARAMS', e instanceof Error ? e.message : 'REST fetch failed');
    } finally {
      clearTimeout(timer);
    }
    if (!Array.isArray(body) || body.length === 0) {
      return err('INVALID_PARAMS', 'REST connector expected non-empty JSON array');
    }
    const first = body[0];
    if (!first || typeof first !== 'object' || Array.isArray(first)) {
      return err('INVALID_PARAMS', 'REST JSON items must be objects');
    }
    const headers: string[] = [];
    const seen = new Set<string>();
    const rawKeys = Object.keys(first as Record<string, unknown>);
    for (const k of rawKeys) {
      const slug = sanitizeSlug(k);
      if (!slug.ok) return slug;
      if (seen.has(slug.value)) {
        return err('INVALID_IDENTIFIER', `Duplicate REST JSON column "${slug.value}"`);
      }
      seen.add(slug.value);
      headers.push(slug.value);
    }
    const rows = body.map((item) => {
      const rec = item as Record<string, unknown>;
      return rawKeys.map((k) => {
        const v = rec[k];
        if (v === null || v === undefined) return null;
        if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
        return JSON.stringify(v);
      });
    });
    return this.materializeRowsTx({
      sourceId: `src_rest_${args.datasetName}`,
      sourceName: parsedUrl.origin + parsedUrl.pathname,
      sourceKind: 'rest_json',
      sourceConfig: { url: parsedUrl.toString() },
      datasetName: args.datasetName,
      headers,
      rows,
      visibilityMarkings: cleanMarkings,
      token: args.token,
    });
  }

  /**
   * Read-only PostgreSQL table connector (reads strictly via visra_ro, blocks internal visra_* tables).
   */
  public async ingestPostgresTable(args: {
    readonly datasetName: string;
    readonly sourceTable: string;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
    readonly maxRows?: number;
  }): Promise<Result<DatasetRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    if (!this.canSeeMarkings(args.token, cleanMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for dataset markings');
    }
    const tableName = args.sourceTable.trim();
    if (!isValidIdentifier(tableName)) {
      return err('INVALID_IDENTIFIER', `Invalid sourceTable "${tableName}"`);
    }
    if (tableName.toLowerCase().startsWith('visra_')) {
      return err('FORBIDDEN', 'Internal visra_* control tables cannot be ingested as datasets');
    }
    const rowLimit = Math.max(1, Math.min(MAX_DATASET_ROWS, Math.floor(args.maxRows ?? 10_000)));
    const colRes = await this.readOnlyPool.query<{ column_name: string }>(
      `SELECT "column_name" FROM "information_schema"."columns"
       WHERE "table_schema" = 'public' AND "table_name" = $1
       ORDER BY "ordinal_position"`,
      [tableName],
    );
    if (colRes.rows.length === 0) {
      return err('TARGET_NOT_FOUND', `Source table "${tableName}" not found in public schema`);
    }
    const headers: string[] = [];
    const seen = new Set<string>();
    for (const r of colRes.rows) {
      const slug = sanitizeSlug(r.column_name);
      if (!slug.ok) return slug;
      if (seen.has(slug.value)) {
        return err('INVALID_IDENTIFIER', `Duplicate sanitized column "${slug.value}"`);
      }
      seen.add(slug.value);
      headers.push(slug.value);
    }
    const quotedCols = colRes.rows.map((r) => `"${r.column_name}"`).join(', ');
    const dataRes = await this.readOnlyPool.query<Record<string, unknown>>(
      `SELECT ${quotedCols} FROM "${tableName}" LIMIT $1`,
      [rowLimit],
    );
    const rows = dataRes.rows.map((rec) =>
      colRes.rows.map((c) => {
        const v = rec[c.column_name];
        if (v === null || v === undefined) return null;
        if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
        if (v instanceof Date) return v.toISOString();
        return JSON.stringify(v);
      }),
    );
    return this.materializeRowsTx({
      sourceId: `src_pg_${tableName}`,
      sourceName: `postgres:${tableName}`,
      sourceKind: 'postgres',
      sourceConfig: { sourceTable: tableName, rowLimit },
      datasetName: args.datasetName,
      headers,
      rows,
      visibilityMarkings: cleanMarkings,
      token: args.token,
    });
  }

  /**
   * S3-compatible object storage connector (AWS S3 / GCS Interop / MinIO / R2) via pure SigV4.
   * Supports `csv`, `json` (array of objects), and `ndjson`.
   */
  public async ingestS3Object(args: {
    readonly datasetName: string;
    readonly bucket: string;
    readonly key: string;
    readonly format: ObjectDataFormat;
    readonly s3Config: S3ConnectorConfig;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
    readonly maxBytes?: number;
  }): Promise<Result<DatasetRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    if (!this.canSeeMarkings(args.token, cleanMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for dataset markings');
    }

    const fetched = await fetchS3ObjectText({
      config: args.s3Config,
      bucket: args.bucket,
      key: args.key,
      ...(args.maxBytes !== undefined ? { maxBytes: args.maxBytes } : {}),
    });
    if (!fetched.ok) return fetched;

    let headers: string[] = [];
    let rows: (string | number | boolean | null)[][] = [];

    if (args.format === 'csv') {
      const parsed = parseCsvRecords(fetched.value);
      if (!parsed.ok) return parsed;
      headers = parsed.value.headers;
      rows = parsed.value.rows;
    } else if (args.format === 'ndjson') {
      const parsed = parseNdjsonRecords(fetched.value);
      if (!parsed.ok) return parsed;
      const seen = new Set<string>();
      for (const h of parsed.value.headers) {
        const slug = sanitizeSlug(h);
        if (!slug.ok) return slug;
        if (seen.has(slug.value)) return err('INVALID_IDENTIFIER', `Duplicate column "${slug.value}"`);
        seen.add(slug.value);
        headers.push(slug.value);
      }
      rows = parsed.value.rows;
    } else {
      let body: unknown;
      try {
        body = JSON.parse(fetched.value);
      } catch {
        return err('INVALID_PARAMS', 'S3 JSON object is not valid JSON');
      }
      if (!Array.isArray(body) || body.length === 0) {
        return err('INVALID_PARAMS', 'S3 JSON connector expects a non-empty array of objects');
      }
      const first = body[0];
      if (!first || typeof first !== 'object' || Array.isArray(first)) {
        return err('INVALID_PARAMS', 'S3 JSON items must be objects');
      }
      const rawKeys = Object.keys(first as Record<string, unknown>);
      const seen = new Set<string>();
      for (const k of rawKeys) {
        const slug = sanitizeSlug(k);
        if (!slug.ok) return slug;
        if (seen.has(slug.value)) return err('INVALID_IDENTIFIER', `Duplicate column "${slug.value}"`);
        seen.add(slug.value);
        headers.push(slug.value);
      }
      rows = body.map((item) => {
        const rec = item as Record<string, unknown>;
        return rawKeys.map((k) => {
          const v = rec[k];
          if (v === null || v === undefined) return null;
          if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
          return JSON.stringify(v);
        });
      });
    }

    return this.materializeRowsTx({
      sourceId: `src_s3_${args.datasetName}`,
      sourceName: `s3://${args.bucket}/${args.key}`,
      sourceKind: 's3',
      sourceConfig: { bucket: args.bucket, key: args.key, format: args.format, endpoint: args.s3Config.endpoint },
      datasetName: args.datasetName,
      headers,
      rows,
      visibilityMarkings: cleanMarkings,
      token: args.token,
    });
  }

  public async listDatasets(token: DelegatedToken | undefined): Promise<readonly DatasetRecord[]> {
    if (!token) return [];
    const res = await this.readOnlyPool.query<{
      dataset_id: string;
      source_id: string | null;
      name: string;
      backing_table: string;
      schema_json: readonly string[];
      row_count: number;
      version: number;
      visibility_markings: Readonly<Record<string, JsonValue>>;
      updated_at: string | Date;
    }>(`SELECT * FROM "visra_datasets" ORDER BY "updated_at" DESC LIMIT 100`);
    return res.rows
      .filter((r) => this.canSeeMarkings(token, r.visibility_markings))
      .map((r) => ({
        datasetId: r.dataset_id,
        sourceId: r.source_id,
        name: r.name,
        backingTable: r.backing_table,
        schema: r.schema_json,
        rowCount: r.row_count,
        version: r.version,
        visibilityMarkings: r.visibility_markings,
        updatedAtIso: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at),
      }));
  }

  public async createPipeline(args: {
    readonly name: string;
    readonly inputDatasets: readonly string[];
    readonly outputDatasetName: string;
    readonly selectSql: string;
    readonly visibilityMarkings: JsonObject;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<PipelineRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    if (args.inputDatasets.length === 0) {
      return err('INVALID_PARAMS', 'Pipeline must declare at least one input dataset');
    }
    let cleanMarkings: Readonly<Record<string, JsonValue>>;
    try {
      cleanMarkings = assertStorableJson(args.visibilityMarkings) as Readonly<Record<string, JsonValue>>;
    } catch (e) {
      return err('UNSERIALIZABLE_VALUE', e instanceof Error ? e.message : String(e));
    }
    if (!this.canSeeMarkings(args.token, cleanMarkings)) {
      return err('FORBIDDEN', 'Caller lacks visibility permission for pipeline markings');
    }
    const outSlug = sanitizeSlug(args.outputDatasetName);
    if (!outSlug.ok) return outSlug;
    const outputTable = `ds_${outSlug.value}`;

    const dsRes = await this.readOnlyPool.query<{
      dataset_id: string;
      name: string;
      backing_table: string;
      visibility_markings: Readonly<Record<string, JsonValue>>;
    }>(
      `SELECT "dataset_id", "name", "backing_table", "visibility_markings" FROM "visra_datasets" WHERE "name" = ANY($1::text[])`,
      [[...args.inputDatasets]],
    );
    const visibleInputs = dsRes.rows.filter((r) => this.canSeeMarkings(args.token!, r.visibility_markings));
    if (visibleInputs.length !== new Set(args.inputDatasets).size) {
      return err('TARGET_NOT_FOUND', 'One or more inputDatasets do not exist');
    }
    const collisionRes = await this.readOnlyPool.query<{ name: string }>(
      `SELECT "name" FROM "visra_datasets" WHERE "backing_table" = $1 AND "name" <> $2 LIMIT 1`,
      [outputTable, args.outputDatasetName],
    );
    if (collisionRes.rows[0]) {
      return err(
        'INVALID_IDENTIFIER',
        `Output table "${outputTable}" is already owned by dataset "${collisionRes.rows[0].name}"`,
      );
    }

    const allowedTables = new Set(visibleInputs.map((r) => r.backing_table));
    const safeSql = validateSafePipelineSql(args.selectSql, allowedTables);
    if (!safeSql.ok) return safeSql;

    const pipelineId = `pip_${randomUUID()}`;
    const client = await this.writePool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO "visra_pipelines"
           ("pipeline_id", "name", "input_datasets", "output_dataset_name", "output_table", "select_sql", "visibility_markings", "created_by")
         VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7::jsonb,$8)`,
        [
          pipelineId,
          args.name,
          JSON.stringify(args.inputDatasets),
          args.outputDatasetName,
          outputTable,
          safeSql.value,
          JSON.stringify(cleanMarkings),
          args.token.actorId,
        ],
      );
      for (const ds of visibleInputs) {
        await this.upsertLineage(client, 'dataset', ds.dataset_id, 'pipeline', pipelineId, 'feeds');
      }
      await client.query('COMMIT');
      return ok({
        pipelineId,
        name: args.name,
        inputDatasets: args.inputDatasets,
        outputDatasetName: args.outputDatasetName,
        outputTable,
        selectSql: safeSql.value,
        visibilityMarkings: cleanMarkings,
        createdBy: args.token.actorId,
      });
    } catch (e) {
      await client.query('ROLLBACK');
      return err('INVALID_PARAMS', e instanceof Error ? e.message : String(e));
    } finally {
      client.release();
    }
  }

  public async runPipeline(args: {
    readonly pipelineId: string;
    readonly token: DelegatedToken | undefined;
  }): Promise<Result<PipelineRunRecord>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const pipRes = await this.readOnlyPool.query<{
      pipeline_id: string;
      name: string;
      input_datasets: readonly string[];
      output_dataset_name: string;
      output_table: string;
      select_sql: string;
      visibility_markings: Readonly<Record<string, JsonValue>>;
    }>(`SELECT * FROM "visra_pipelines" WHERE "pipeline_id" = $1 LIMIT 1`, [args.pipelineId]);
    const pip = pipRes.rows[0];
    if (!pip || !this.canSeeMarkings(args.token, pip.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `Pipeline "${args.pipelineId}" not found`);
    }

    const runId = `run_${randomUUID()}`;
    const startedAtIso = new Date().toISOString();
    const tempTable = `tmp_pip_${randomUUID().replace(/-/g, '').slice(0, 10)}`;

    const client = await this.writePool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO "visra_pipeline_runs" ("run_id", "pipeline_id", "status", "triggered_by", "started_at")
         VALUES ($1,$2,'RUNNING',$3,$4)`,
        [runId, pip.pipeline_id, args.token.actorId, startedAtIso],
      );
      await client.query(`CREATE TABLE "${tempTable}" AS ${pip.select_sql}`);
      const countRes = await client.query<{ c: string | number }>(`SELECT COUNT(*) AS "c" FROM "${tempTable}"`);
      const rowsWritten = Number(countRes.rows[0]?.c ?? 0);

      const colsRes = await client.query<{ column_name: string }>(
        `SELECT "column_name" FROM "information_schema"."columns"
         WHERE "table_schema" = 'public' AND "table_name" = $1
         ORDER BY "ordinal_position"`,
        [tempTable],
      );
      const schemaCols = colsRes.rows.map((r) => r.column_name);

      await client.query(`DROP TABLE IF EXISTS "${pip.output_table}"`);
      await client.query(`ALTER TABLE "${tempTable}" RENAME TO "${pip.output_table}"`);
      await client.query(`SAVEPOINT grant_ro_pip`);
      try {
        await client.query(`GRANT SELECT ON "${pip.output_table}" TO visra_ro`);
        await client.query(`RELEASE SAVEPOINT grant_ro_pip`);
      } catch {
        await client.query(`ROLLBACK TO SAVEPOINT grant_ro_pip`);
      }

      const outDsId = `ds_${randomUUID()}`;
      const dsRes = await client.query<{ dataset_id: string }>(
        `INSERT INTO "visra_datasets"
           ("dataset_id", "source_id", "name", "backing_table", "schema_json", "row_count", "version", "visibility_markings")
         VALUES ($1,NULL,$2,$3,$4::jsonb,$5,1,$6::jsonb)
         ON CONFLICT ("name") DO UPDATE
           SET "backing_table" = EXCLUDED."backing_table",
               "schema_json" = EXCLUDED."schema_json",
               "row_count" = EXCLUDED."row_count",
               "version" = "visra_datasets"."version" + 1,
               "updated_at" = NOW()
         RETURNING "dataset_id"`,
        [
          outDsId,
          pip.output_dataset_name,
          pip.output_table,
          JSON.stringify(schemaCols),
          rowsWritten,
          JSON.stringify(pip.visibility_markings),
        ],
      );
      const savedDsId = dsRes.rows[0]!.dataset_id;
      await this.upsertLineage(client, 'pipeline', pip.pipeline_id, 'dataset', savedDsId, 'produces');

      const finishedAtIso = new Date().toISOString();
      await client.query(
        `UPDATE "visra_pipeline_runs"
         SET "status" = 'SUCCEEDED', "rows_written" = $2, "finished_at" = $3
         WHERE "run_id" = $1`,
        [runId, rowsWritten, finishedAtIso],
      );
      await client.query('COMMIT');
      return ok({
        runId,
        pipelineId: pip.pipeline_id,
        status: 'SUCCEEDED',
        rowsWritten,
        errorMessage: null,
        triggeredBy: args.token.actorId,
        startedAtIso,
        finishedAtIso,
      });
    } catch (e) {
      await client.query('ROLLBACK');
      const msg = e instanceof Error ? e.message : String(e);
      await this.writePool.query(
        `INSERT INTO "visra_pipeline_runs" ("run_id", "pipeline_id", "status", "error_message", "triggered_by", "started_at", "finished_at")
         VALUES ($1,$2,'FAILED',$3,$4,$5,NOW())`,
        [runId, pip.pipeline_id, msg, args.token.actorId, startedAtIso],
      );
      return err('SQL_PITFALL_REJECTED', msg);
    } finally {
      client.release();
    }
  }

  public async getLineageGraph(token: DelegatedToken | undefined): Promise<LineageGraph> {
    if (!token) return { nodes: [], edges: [] };
    const [srcRes, dsRes, pipRes, edgeRes] = await Promise.all([
      this.readOnlyPool.query<{ source_id: string; visibility_markings: Readonly<Record<string, JsonValue>> }>(
        `SELECT "source_id", "visibility_markings" FROM "visra_data_sources"`,
      ),
      this.readOnlyPool.query<{ dataset_id: string; visibility_markings: Readonly<Record<string, JsonValue>> }>(
        `SELECT "dataset_id", "visibility_markings" FROM "visra_datasets"`,
      ),
      this.readOnlyPool.query<{ pipeline_id: string; visibility_markings: Readonly<Record<string, JsonValue>> }>(
        `SELECT "pipeline_id", "visibility_markings" FROM "visra_pipelines"`,
      ),
      this.readOnlyPool.query<{
        upstream_kind: string;
        upstream_id: string;
        downstream_kind: string;
        downstream_id: string;
        relation: string;
      }>(`SELECT "upstream_kind", "upstream_id", "downstream_kind", "downstream_id", "relation" FROM "visra_lineage_edges" ORDER BY "created_at" ASC LIMIT 500`),
    ]);

    const visibleKeys = new Set<string>();
    for (const r of srcRes.rows) {
      if (this.canSeeMarkings(token, r.visibility_markings)) visibleKeys.add(`source:${r.source_id}`);
    }
    for (const r of dsRes.rows) {
      if (this.canSeeMarkings(token, r.visibility_markings)) visibleKeys.add(`dataset:${r.dataset_id}`);
    }
    for (const r of pipRes.rows) {
      if (this.canSeeMarkings(token, r.visibility_markings)) visibleKeys.add(`pipeline:${r.pipeline_id}`);
    }

    const nodeMap = new Map<string, { id: string; kind: string }>();
    const edges = edgeRes.rows
      .filter(
        (r) =>
          visibleKeys.has(`${r.upstream_kind}:${r.upstream_id}`) &&
          visibleKeys.has(`${r.downstream_kind}:${r.downstream_id}`),
      )
      .map((r) => {
        nodeMap.set(`${r.upstream_kind}:${r.upstream_id}`, { id: r.upstream_id, kind: r.upstream_kind });
        nodeMap.set(`${r.downstream_kind}:${r.downstream_id}`, { id: r.downstream_id, kind: r.downstream_kind });
        return {
          upstreamKind: r.upstream_kind,
          upstreamId: r.upstream_id,
          downstreamKind: r.downstream_kind,
          downstreamId: r.downstream_id,
          relation: r.relation,
        };
      });
    return { nodes: Array.from(nodeMap.values()), edges };
  }

  public async listPipelines(token: DelegatedToken | undefined): Promise<readonly PipelineRecord[]> {
    if (!token) return [];
    const res = await this.readOnlyPool.query<{
      pipeline_id: string;
      name: string;
      input_datasets: readonly string[];
      output_dataset_name: string;
      output_table: string;
      select_sql: string;
      visibility_markings: Readonly<Record<string, JsonValue>>;
      created_by: string;
    }>(`SELECT * FROM "visra_pipelines" ORDER BY "updated_at" DESC LIMIT 100`);
    return res.rows
      .filter((r) => this.canSeeMarkings(token, r.visibility_markings))
      .map((r) => ({
        pipelineId: r.pipeline_id,
        name: r.name,
        inputDatasets: r.input_datasets,
        outputDatasetName: r.output_dataset_name,
        outputTable: r.output_table,
        selectSql: r.select_sql,
        visibilityMarkings: r.visibility_markings,
        createdBy: r.created_by,
      }));
  }

  public async listPipelineRuns(
    token: DelegatedToken | undefined,
    pipelineId?: string,
    limit = 30,
  ): Promise<readonly PipelineRunRecord[]> {
    if (!token) return [];
    const visible = await this.listPipelines(token);
    const visibleIds = new Set(visible.map((p) => p.pipelineId));
    if (visibleIds.size === 0) return [];
    if (pipelineId && !visibleIds.has(pipelineId)) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const targetIds = pipelineId ? [pipelineId] : Array.from(visibleIds);
    const res = await this.readOnlyPool.query<{
      run_id: string;
      pipeline_id: string;
      status: 'RUNNING' | 'SUCCEEDED' | 'FAILED';
      rows_written: number;
      error_message: string | null;
      triggered_by: string;
      started_at: string | Date;
      finished_at: string | Date | null;
    }>(
      `SELECT * FROM "visra_pipeline_runs"
       WHERE "pipeline_id" = ANY($1::text[])
       ORDER BY "started_at" DESC
       LIMIT $2`,
      [targetIds, safeLimit],
    );
    return res.rows.map((r) => ({
      runId: r.run_id,
      pipelineId: r.pipeline_id,
      status: r.status,
      rowsWritten: r.rows_written,
      errorMessage: r.error_message,
      triggeredBy: r.triggered_by,
      startedAtIso: r.started_at instanceof Date ? r.started_at.toISOString() : String(r.started_at),
      finishedAtIso: r.finished_at
        ? r.finished_at instanceof Date
          ? r.finished_at.toISOString()
          : String(r.finished_at)
        : null,
    }));
  }

  public async previewDatasetRows(args: {
    readonly datasetName: string;
    readonly token: DelegatedToken | undefined;
    readonly limit?: number;
  }): Promise<Result<{ readonly schema: readonly string[]; readonly rows: readonly Readonly<Record<string, JsonValue>>[]; readonly totalRows: number }>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const safeLimit = args.limit ?? 25;
    if (!Number.isInteger(safeLimit) || safeLimit < 1 || safeLimit > 50) {
      return err('QUERY_LIMIT_EXCEEDED', 'limit must be an integer between 1 and 50');
    }
    const dsRes = await this.readOnlyPool.query<{
      backing_table: string;
      schema_json: readonly string[];
      row_count: number;
      visibility_markings: Readonly<Record<string, JsonValue>>;
    }>(`SELECT "backing_table", "schema_json", "row_count", "visibility_markings" FROM "visra_datasets" WHERE "name" = $1 LIMIT 1`, [
      args.datasetName,
    ]);
    const ds = dsRes.rows[0];
    if (!ds || !this.canSeeMarkings(args.token, ds.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `Dataset "${args.datasetName}" not found`);
    }
    if (!isValidIdentifier(ds.backing_table)) {
      return err('INVALID_IDENTIFIER', `Invalid backing table "${ds.backing_table}"`);
    }
    const rowsRes = await this.readOnlyPool.query<Readonly<Record<string, JsonValue>>>(
      `SELECT * FROM "${ds.backing_table}" LIMIT $1`,
      [safeLimit],
    );
    return ok({ schema: ds.schema_json, rows: rowsRes.rows, totalRows: ds.row_count });
  }

  public async exportDatasetRows(args: {
    readonly datasetName: string;
    readonly token: DelegatedToken | undefined;
    readonly maxRows?: number;
  }): Promise<Result<{ readonly schema: readonly string[]; readonly rows: readonly Readonly<Record<string, JsonValue>>[]; readonly totalRows: number }>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const safeLimit = args.maxRows ?? MAX_DATASET_ROWS;
    if (!Number.isInteger(safeLimit) || safeLimit < 1 || safeLimit > MAX_DATASET_ROWS) {
      return err('QUERY_LIMIT_EXCEEDED', `maxRows must be an integer between 1 and ${MAX_DATASET_ROWS}`);
    }
    const dsRes = await this.readOnlyPool.query<{
      backing_table: string;
      schema_json: readonly string[];
      row_count: number;
      visibility_markings: Readonly<Record<string, JsonValue>>;
    }>(
      `SELECT "backing_table", "schema_json", "row_count", "visibility_markings" FROM "visra_datasets" WHERE "name" = $1 LIMIT 1`,
      [args.datasetName],
    );
    const ds = dsRes.rows[0];
    if (!ds || !this.canSeeMarkings(args.token, ds.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `Dataset "${args.datasetName}" not found`);
    }
    if (!isValidIdentifier(ds.backing_table)) {
      return err('INVALID_IDENTIFIER', `Invalid backing table "${ds.backing_table}"`);
    }
    for (const col of ds.schema_json) {
      if (!isValidIdentifier(col)) {
        return err('INVALID_IDENTIFIER', `Invalid column "${col}" in dataset "${args.datasetName}"`);
      }
    }
    const rowsRes = await this.readOnlyPool.query<Readonly<Record<string, JsonValue>>>(
      `SELECT * FROM "${ds.backing_table}" LIMIT $1`,
      [safeLimit],
    );
    return ok({ schema: ds.schema_json, rows: rowsRes.rows, totalRows: ds.row_count });
  }

  public async aggregateDataset(args: {
    readonly datasetName: string;
    readonly groupByColumn: string;
    readonly token: DelegatedToken | undefined;
    readonly maxBuckets?: number;
  }): Promise<Result<{ readonly column: string; readonly totalRows: number; readonly buckets: readonly { readonly bucket: string; readonly count: number }[] }>> {
    if (!args.token) return err('UNAUTHORIZED', 'Missing principal token (fail-closed)');
    const maxBuckets = args.maxBuckets ?? 25;
    if (!Number.isInteger(maxBuckets) || maxBuckets < 1 || maxBuckets > 25) {
      return err('QUERY_LIMIT_EXCEEDED', 'maxBuckets must be between 1 and 25');
    }
    const dsRes = await this.readOnlyPool.query<{
      backing_table: string;
      schema_json: readonly string[];
      row_count: number;
      visibility_markings: Readonly<Record<string, JsonValue>>;
    }>(`SELECT "backing_table", "schema_json", "row_count", "visibility_markings" FROM "visra_datasets" WHERE "name" = $1 LIMIT 1`, [
      args.datasetName,
    ]);
    const ds = dsRes.rows[0];
    if (!ds || !this.canSeeMarkings(args.token, ds.visibility_markings)) {
      return err('TARGET_NOT_FOUND', `Dataset "${args.datasetName}" not found`);
    }
    if (!isValidIdentifier(ds.backing_table) || !isValidIdentifier(args.groupByColumn)) {
      return err('INVALID_IDENTIFIER', 'Invalid backing table or groupByColumn');
    }
    if (!ds.schema_json.includes(args.groupByColumn)) {
      return err('INVALID_IDENTIFIER', `Column "${args.groupByColumn}" is not in dataset "${args.datasetName}"`);
    }
    const res = await this.readOnlyPool.query<{ bucket: string; count: string | number }>(
      `SELECT COALESCE("${args.groupByColumn}"::text, '(null)') AS "bucket", COUNT(*) AS "count"
       FROM "${ds.backing_table}"
       GROUP BY "${args.groupByColumn}"
       ORDER BY COUNT(*) DESC, "bucket" ASC
       LIMIT $1`,
      [maxBuckets],
    );
    return ok({
      column: args.groupByColumn,
      totalRows: ds.row_count,
      buckets: res.rows.map((r) => ({ bucket: String(r.bucket), count: Number(r.count) })),
    });
  }
}
