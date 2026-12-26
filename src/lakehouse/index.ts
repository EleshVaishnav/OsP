/**
 * Visra v1.1.0 — Embedded DuckDB + Parquet Analytical Lakehouse (src/lakehouse/index.ts).
 *
 * Runs alongside PostgreSQL 17 (OLTP write fences, action ledger, visibility pushdown)
 * as an optional OLAP engine powered by `@duckdb/node-api` (optionalDependency).
 *
 * Security boundaries (fail-closed):
 * - If `@duckdb/node-api` is missing or `VISRA_LAKEHOUSE_DIR` is unset, lakehouse stays disabled (503).
 * - Parquet files have NO per-row Postgres markings; callers MUST hold `admin` or `visra_operator` role.
 * - Read queries run inside an ephemeral in-memory DuckDB instance configured with:
 *     `allowed_directories = [rootReal]`, `enable_external_access = false`,
 *     `autoinstall_known_extensions = false`, `autoload_known_extensions = false`,
 *     `lock_configuration = true`.
 * - SQL validator requires SELECT/WITH, rejects DDL/DML/comments/semicolons/remote URIs/system tables,
 *   and restricts `read_parquet('...')` to plain basenames resolving strictly inside `rootReal`.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  err,
  isValidIdentifier,
  ok,
  type JsonObject,
  type JsonValue,
  type Result,
} from '../contract/index.js';

export const DEFAULT_LAKEHOUSE_LIMIT = 100;
export const MAX_LAKEHOUSE_LIMIT = 500;
export const MAX_LAKEHOUSE_EXPORT_ROWS = 50_000;
export const MAX_LAKEHOUSE_COLUMNS = 200;

export interface ParquetFileInfo {
  readonly fileName: string;
  readonly sizeBytes: number;
  readonly updatedAtIso: string;
}

export interface LakehouseQueryResult {
  readonly rows: readonly JsonObject[];
  readonly rowCount: number;
  readonly truncated: boolean;
  readonly appliedLimit: number;
  readonly engineVersion: string;
}

export interface LakehouseExportResult {
  readonly fileName: string;
  readonly rowCount: number;
  readonly sizeBytes: number;
  readonly columns: readonly string[];
}

export interface DuckDbLakehouseStatus {
  readonly enabled: boolean;
  readonly available: boolean;
  readonly engineVersion: string | null;
}

interface DuckDbPreparedLike {
  bindNull(index: number): void;
  bindBoolean(index: number, value: boolean): void;
  bindDouble(index: number, value: number): void;
  bindVarchar(index: number, value: string): void;
  run(): Promise<unknown>;
}

interface DuckDbReaderLike {
  getRowObjects(): Record<string, unknown>[];
}

interface DuckDbConnectionLike {
  run(sql: string): Promise<unknown>;
  runAndReadAll(sql: string): Promise<DuckDbReaderLike>;
  prepare(sql: string): Promise<DuckDbPreparedLike>;
  closeSync(): void;
}

interface DuckDbInstanceLike {
  connect(): Promise<DuckDbConnectionLike>;
  closeSync(): void;
}

interface DuckDbModuleLike {
  DuckDBInstance: {
    create(path: string, options?: Record<string, string>): Promise<DuckDbInstanceLike>;
  };
}

const BANNED_LAKEHOUSE_KEYWORDS =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|COPY|ATTACH|DETACH|PRAGMA|INSTALL|LOAD|EXPORT|IMPORT|CALL|SET|RESET|VACUUM|CHECKPOINT|USE|READ_CSV|READ_CSV_AUTO|READ_JSON|READ_JSON_AUTO|READ_TEXT|READ_BLOB|READ_PARQUET_META|GLOB|GETENV|CURRENT_SETTING|HTTPFS|INFORMATION_SCHEMA|PG_CATALOG|SECRET)\b/i;

const BANNED_LAKEHOUSE_PREFIXES = /\b(DUCKDB_|PRAGMA_|SQLITE_)[A-Z0-9_]*/i;
const PARQUET_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,80}\.parquet$/;

export function resolveLakehouseDirFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): Result<string | undefined> {
  const raw = env['VISRA_LAKEHOUSE_DIR'];
  if (!raw || !raw.trim()) {
    return ok(undefined);
  }
  if (raw.includes('\0')) {
    return err('INVALID_PARAMS', 'VISRA_LAKEHOUSE_DIR must not contain null bytes');
  }
  return ok(path.resolve(raw.trim()));
}

export function isValidParquetFileName(name: string): boolean {
  if (!name || name.includes('..') || name.includes('/') || name.includes('\\')) {
    return false;
  }
  return PARQUET_NAME_REGEX.test(name);
}

function escapeSqlLiteral(value: string): string {
  return value.replaceAll("'", "''");
}

function isInsideRoot(rootReal: string, candidate: string): boolean {
  return candidate.startsWith(rootReal + path.sep);
}

export function normalizeDuckDbValue(value: unknown): JsonValue {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') {
    const asNum = Number(value);
    if (
      value >= BigInt(Number.MIN_SAFE_INTEGER) &&
      value <= BigInt(Number.MAX_SAFE_INTEGER) &&
      Number.isSafeInteger(asNum)
    ) {
      return asNum;
    }
    return value.toString();
  }
  if (value instanceof Date) return value.toISOString();
  if (value instanceof Uint8Array) return Buffer.from(value).toString('base64');
  if (Array.isArray(value)) return value.map((item) => normalizeDuckDbValue(item));
  if (typeof value === 'object') {
    const str = String(value);
    if (str !== '[object Object]') {
      return str;
    }
    const out: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = normalizeDuckDbValue(v);
    }
    return out;
  }
  return String(value);
}

function normalizeRow(row: Record<string, unknown>): JsonObject {
  const out: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(row)) {
    out[k] = normalizeDuckDbValue(v);
  }
  return out;
}

type ColumnKind = 'BOOLEAN' | 'DOUBLE' | 'VARCHAR';

function inferColumnKinds(
  headers: readonly string[],
  rows: readonly Readonly<Record<string, unknown>>[],
): readonly ColumnKind[] {
  return headers.map((col) => {
    let sawBool = false;
    let sawNum = false;
    let sawOther = false;
    for (const row of rows) {
      const v = row[col];
      if (v === null || v === undefined) continue;
      if (typeof v === 'boolean') sawBool = true;
      else if (typeof v === 'number' && Number.isFinite(v)) sawNum = true;
      else sawOther = true;
      if (sawOther || (sawBool && sawNum)) return 'VARCHAR';
    }
    if (sawBool && !sawNum) return 'BOOLEAN';
    if (sawNum && !sawBool) return 'DOUBLE';
    return 'VARCHAR';
  });
}

async function resolveSafeParquetPath(
  rootReal: string,
  fileName: string,
  mustExist: boolean,
): Promise<Result<string>> {
  if (!isValidParquetFileName(fileName)) {
    return err(
      'INVALID_PARAMS',
      `Invalid parquet file name "${fileName}". Use a plain basename ending in .parquet (no paths or "..").`,
    );
  }
  const candidate = path.resolve(rootReal, fileName);
  if (!isInsideRoot(rootReal, candidate)) {
    return err('FORBIDDEN', `Parquet path escapes VISRA_LAKEHOUSE_DIR: "${fileName}"`);
  }
  if (mustExist) {
    try {
      const real = await fs.realpath(candidate);
      if (!isInsideRoot(rootReal, real)) {
        return err('FORBIDDEN', `Parquet symlink escapes VISRA_LAKEHOUSE_DIR: "${fileName}"`);
      }
      const stat = await fs.stat(real);
      if (!stat.isFile()) {
        return err('TARGET_NOT_FOUND', `Parquet file "${fileName}" not found`);
      }
      return ok(real);
    } catch {
      return err('TARGET_NOT_FOUND', `Parquet file "${fileName}" not found`);
    }
  }
  try {
    const lstat = await fs.lstat(candidate);
    if (lstat.isSymbolicLink()) {
      return err('FORBIDDEN', `Refusing to write through symlink "${fileName}"`);
    }
  } catch {
    // Target does not exist yet — safe to write.
  }
  return ok(candidate);
}

/**
 * Validates read-only DuckDB SQL and rewrites every `read_parquet('<basename>.parquet')`
 * call to its verified canonical path strictly inside `rootReal`.
 */
export async function validateSafeLakehouseSql(
  sql: string,
  rootReal: string,
): Promise<Result<string>> {
  if (typeof sql !== 'string') {
    return err('INVALID_PARAMS', 'sql must be a string');
  }
  const trimmed = sql.trim().replace(/;$/, '').trim();
  if (!trimmed) {
    return err('SQL_PITFALL_REJECTED', 'Lakehouse SQL must be non-empty');
  }
  if (trimmed.length > 8000) {
    return err('QUERY_LIMIT_EXCEEDED', 'Lakehouse SQL exceeds 8000 character limit');
  }
  if (!/^(SELECT|WITH)\b/i.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'Lakehouse SQL must start with SELECT or WITH');
  }
  if (trimmed.includes(';')) {
    return err('SQL_PITFALL_REJECTED', 'Semicolons are forbidden inside lakehouse SQL');
  }
  if (/--|\/\*/.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'SQL comments are forbidden inside lakehouse SQL');
  }
  if (trimmed.includes('://')) {
    return err('FORBIDDEN', 'Remote URIs are forbidden inside lakehouse SQL');
  }
  if (BANNED_LAKEHOUSE_KEYWORDS.test(trimmed) || BANNED_LAKEHOUSE_PREFIXES.test(trimmed)) {
    return err('SQL_PITFALL_REJECTED', 'Lakehouse SQL contains forbidden DDL/DML, pragma, or external-reader token');
  }

  // Validate and rewrite every read_parquet('basename.parquet') reference.
  const totalRefs = Array.from(trimmed.matchAll(/\bread_parquet\b/gi)).length;
  const callRegex = /\bread_parquet\s*\(\s*'([^']*)'\s*\)/gi;
  const matches = Array.from(trimmed.matchAll(callRegex));
  if (matches.length !== totalRefs) {
    return err(
      'SQL_PITFALL_REJECTED',
      "Every read_parquet(...) call must take a single single-quoted basename literal, e.g. read_parquet('shipments.parquet')",
    );
  }

  let rewritten = trimmed;
  // Replace from end to start so match indices remain valid.
  for (let i = matches.length - 1; i >= 0; i -= 1) {
    const m = matches[i]!;
    const rawName = m[1] ?? '';
    const resolved = await resolveSafeParquetPath(rootReal, rawName, true);
    if (!resolved.ok) return resolved;
    const replacement = `read_parquet('${escapeSqlLiteral(resolved.value)}')`;
    const idx = m.index ?? 0;
    rewritten = rewritten.slice(0, idx) + replacement + rewritten.slice(idx + m[0].length);
  }

  return ok(rewritten);
}

export class DuckDbLakehouse {
  private readonly rootDir: string;
  private readonly maxRows: number;
  private modulePromise: Promise<DuckDbModuleLike | null> | null = null;
  private cachedVersion: string | null = null;

  constructor(args: { readonly rootDir: string; readonly maxRows?: number }) {
    this.rootDir = path.resolve(args.rootDir);
    this.maxRows = Math.max(1, Math.min(MAX_LAKEHOUSE_LIMIT, args.maxRows ?? MAX_LAKEHOUSE_LIMIT));
  }

  public getRootDir(): string {
    return this.rootDir;
  }

  private async loadModule(): Promise<DuckDbModuleLike | null> {
    if (!this.modulePromise) {
      this.modulePromise = (async () => {
        try {
          // Optional dependency: typed structurally so build passes even without @duckdb/node-api.
          const spec = '@duckdb/node-api';
          const mod = (await import(spec)) as Partial<DuckDbModuleLike>;
          if (!mod.DuckDBInstance || typeof mod.DuckDBInstance.create !== 'function') {
            return null;
          }
          return mod as DuckDbModuleLike;
        } catch {
          return null;
        }
      })();
    }
    return this.modulePromise;
  }

  public async isAvailable(): Promise<boolean> {
    return (await this.loadModule()) !== null;
  }

  public async getStatus(): Promise<DuckDbLakehouseStatus> {
    const mod = await this.loadModule();
    if (!mod) {
      return { enabled: true, available: false, engineVersion: null };
    }
    if (!this.cachedVersion) {
      let inst: DuckDbInstanceLike | null = null;
      let conn: DuckDbConnectionLike | null = null;
      try {
        inst = await mod.DuckDBInstance.create(':memory:', {
          autoinstall_known_extensions: 'false',
          autoload_known_extensions: 'false',
        });
        conn = await inst.connect();
        const r = await conn.runAndReadAll('SELECT version() AS ver');
        const row = r.getRowObjects()[0];
        this.cachedVersion = typeof row?.['ver'] === 'string' ? row['ver'] : 'unknown';
      } catch {
        this.cachedVersion = null;
      } finally {
        conn?.closeSync();
        inst?.closeSync();
      }
    }
    return { enabled: true, available: true, engineVersion: this.cachedVersion };
  }

  private async ensureRootReal(): Promise<string> {
    await fs.mkdir(this.rootDir, { recursive: true });
    return fs.realpath(this.rootDir);
  }

  public async listParquetFiles(): Promise<Result<readonly ParquetFileInfo[]>> {
    try {
      const rootReal = await this.ensureRootReal();
      const entries = await fs.readdir(rootReal, { withFileTypes: true });
      const files: ParquetFileInfo[] = [];
      for (const entry of entries) {
        if (!entry.name.endsWith('.parquet') || !isValidParquetFileName(entry.name)) continue;
        if (entry.isSymbolicLink()) {
          const real = await fs.realpath(path.join(rootReal, entry.name)).catch(() => null);
          if (!real || !isInsideRoot(rootReal, real)) continue;
        } else if (!entry.isFile()) {
          continue;
        }
        const stat = await fs.stat(path.join(rootReal, entry.name));
        if (!stat.isFile()) continue;
        files.push({
          fileName: entry.name,
          sizeBytes: stat.size,
          updatedAtIso: stat.mtime.toISOString(),
        });
      }
      files.sort((a, b) => a.fileName.localeCompare(b.fileName));
      return ok(files);
    } catch (e) {
      return err('INVALID_PARAMS', e instanceof Error ? e.message : String(e));
    }
  }

  public async exportRowsToParquet(args: {
    readonly fileName: string;
    readonly headers: readonly string[];
    readonly rows: readonly Readonly<Record<string, unknown>>[];
  }): Promise<Result<LakehouseExportResult>> {
    const mod = await this.loadModule();
    if (!mod) {
      return err('MISSING_POLICY', 'DuckDB native module (@duckdb/node-api) is not installed');
    }
    if (args.headers.length === 0 || args.headers.length > MAX_LAKEHOUSE_COLUMNS) {
      return err('INVALID_PARAMS', `headers must contain 1..${MAX_LAKEHOUSE_COLUMNS} columns`);
    }
    for (const h of args.headers) {
      if (!isValidIdentifier(h)) {
        return err('INVALID_IDENTIFIER', `Invalid parquet column identifier "${h}"`);
      }
    }
    if (args.rows.length > MAX_LAKEHOUSE_EXPORT_ROWS) {
      return err(
        'QUERY_LIMIT_EXCEEDED',
        `Export exceeds ${MAX_LAKEHOUSE_EXPORT_ROWS} rows ceiling`,
      );
    }

    const rootReal = await this.ensureRootReal();
    const targetRes = await resolveSafeParquetPath(rootReal, args.fileName, false);
    if (!targetRes.ok) return targetRes;

    const targetPath = targetRes.value;
    const tempPath = path.join(rootReal, `.tmp-${randomUUID()}.parquet`);
    const kinds = inferColumnKinds(args.headers, args.rows);

    let inst: DuckDbInstanceLike | null = null;
    let conn: DuckDbConnectionLike | null = null;
    try {
      inst = await mod.DuckDBInstance.create(':memory:', {
        autoinstall_known_extensions: 'false',
        autoload_known_extensions: 'false',
      });
      conn = await inst.connect();
      await conn.run(`SET allowed_directories = ['${escapeSqlLiteral(rootReal)}']`);
      await conn.run('SET enable_external_access = false');
      await conn.run('SET lock_configuration = true');

      const colDefs = args.headers
        .map((h, i) => `"${h}" ${kinds[i]}`)
        .join(', ');
      await conn.run(`CREATE TABLE "_visra_export" (${colDefs})`);

      if (args.rows.length > 0) {
        const placeholders = args.headers.map((_, i) => `$${i + 1}`).join(', ');
        const ps = await conn.prepare(`INSERT INTO "_visra_export" VALUES (${placeholders})`);
        for (const row of args.rows) {
          for (let i = 0; i < args.headers.length; i += 1) {
            const col = args.headers[i]!;
            const kind = kinds[i]!;
            const val = row[col];
            const idx = i + 1;
            if (val === null || val === undefined) {
              ps.bindNull(idx);
            } else if (kind === 'BOOLEAN' && typeof val === 'boolean') {
              ps.bindBoolean(idx, val);
            } else if (kind === 'DOUBLE' && typeof val === 'number' && Number.isFinite(val)) {
              ps.bindDouble(idx, val);
            } else {
              ps.bindVarchar(idx, typeof val === 'object' ? JSON.stringify(val) : String(val));
            }
          }
          await ps.run();
        }
      }

      await conn.run(
        `COPY "_visra_export" TO '${escapeSqlLiteral(tempPath)}' (FORMAT PARQUET)`,
      );
      await fs.rename(tempPath, targetPath);
      const stat = await fs.stat(targetPath);
      return ok({
        fileName: args.fileName,
        rowCount: args.rows.length,
        sizeBytes: stat.size,
        columns: [...args.headers],
      });
    } catch (e) {
      await fs.rm(tempPath, { force: true }).catch(() => undefined);
      return err('INVALID_PARAMS', e instanceof Error ? e.message : String(e));
    } finally {
      conn?.closeSync();
      inst?.closeSync();
    }
  }

  public async runQuery(args: {
    readonly sql: string;
    readonly limit?: number;
  }): Promise<Result<LakehouseQueryResult>> {
    const mod = await this.loadModule();
    if (!mod) {
      return err('MISSING_POLICY', 'DuckDB native module (@duckdb/node-api) is not installed');
    }
    const requestedLimit = args.limit ?? DEFAULT_LAKEHOUSE_LIMIT;
    if (
      !Number.isInteger(requestedLimit) ||
      requestedLimit < 1 ||
      requestedLimit > this.maxRows
    ) {
      return err(
        'QUERY_LIMIT_EXCEEDED',
        `limit must be an integer between 1 and ${this.maxRows}`,
      );
    }

    const rootReal = await this.ensureRootReal();
    const safeSqlRes = await validateSafeLakehouseSql(args.sql, rootReal);
    if (!safeSqlRes.ok) return safeSqlRes;

    let inst: DuckDbInstanceLike | null = null;
    let conn: DuckDbConnectionLike | null = null;
    try {
      inst = await mod.DuckDBInstance.create(':memory:', {
        autoinstall_known_extensions: 'false',
        autoload_known_extensions: 'false',
      });
      conn = await inst.connect();
      // Defense-in-depth: lock DuckDB filesystem access strictly to rootReal.
      await conn.run(`SET allowed_directories = ['${escapeSqlLiteral(rootReal)}']`);
      await conn.run('SET enable_external_access = false');
      await conn.run('SET lock_configuration = true');

      const verRes = await conn.runAndReadAll('SELECT version() AS ver');
      const verRow = verRes.getRowObjects()[0];
      const engineVersion = typeof verRow?.['ver'] === 'string' ? verRow['ver'] : 'unknown';
      this.cachedVersion = engineVersion;

      const wrappedSql = `SELECT * FROM (${safeSqlRes.value}) AS _visra_lakehouse_q LIMIT ${requestedLimit + 1}`;
      const reader = await conn.runAndReadAll(wrappedSql);
      const rawRows = reader.getRowObjects();
      const truncated = rawRows.length > requestedLimit;
      const sliced = truncated ? rawRows.slice(0, requestedLimit) : rawRows;
      const normalized = sliced.map(normalizeRow);
      return ok({
        rows: normalized,
        rowCount: normalized.length,
        truncated,
        appliedLimit: requestedLimit,
        engineVersion,
      });
    } catch (e) {
      return err('SQL_PITFALL_REJECTED', e instanceof Error ? e.message : String(e));
    } finally {
      conn?.closeSync();
      inst?.closeSync();
    }
  }
}
