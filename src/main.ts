/**
 * Visra single entrypoint (ADR-0004):
 *   node dist/main.js --role=server | mcp | reconciler | cli
 *
 * Zero default secrets or admin/admin123 credentials (fails closed on startup).
 */

import http from 'node:http';
import readline from 'node:readline';
import {
  err,
  type ActionTypeDef,
  type JsonValue,
  type ObjectTypeDef,
} from './contract/index.js';
import type { DelegatedToken } from './policy/index.js';
import { ActionLedger } from './ledger/index.js';
import { buildBoundedSelectSql } from './query/index.js';
import { exportContractIr } from './export/index.js';
import { InMemoryStagingStore } from './staging/index.js';

type VisraRole = 'server' | 'mcp' | 'reconciler' | 'cli';

function parseRole(argv: readonly string[]): VisraRole {
  const flag = argv.find((a) => a.startsWith('--role='));
  const value = flag ? flag.slice('--role='.length) : 'server';
  if (value === 'server' || value === 'mcp' || value === 'reconciler' || value === 'cli') {
    return value;
  }
  console.error(`Invalid --role="${value}". Expected: server | mcp | reconciler | cli`);
  process.exit(2);
}

function requireProductionEnv(): void {
  const mode = process.env['VISRA_MODE'] ?? 'production';
  if (mode === 'local-dev') return;
  const required = ['DATABASE_URL', 'DATABASE_READONLY_URL', 'VISRA_TOKEN_SIGNING_KEY'];
  const missing = required.filter((k) => {
    const v = process.env[k];
    return !v || v.trim() === '' || v.includes('CHANGE_ME');
  });
  if (missing.length > 0) {
    console.error(
      `Startup aborted (fail-closed): missing or placeholder env vars: ${missing.join(', ')}`,
    );
    process.exit(1);
  }
}

function buildEmptyDefaultLedger(): {
  ledger: ActionLedger;
  objectTypes: Map<string, ObjectTypeDef>;
  actionTypes: Map<string, ActionTypeDef>;
  staging: InMemoryStagingStore;
} {
  const objectTypes = new Map<string, ObjectTypeDef>();
  const actionTypes = new Map<string, ActionTypeDef>();
  const ledger = new ActionLedger({
    objectTypes,
    actionTypes,
    adapters: new Map(),
    policies: { getPolicy: () => undefined }, // Fail-closed until domain contract registers policies.
    revocation: { isRevoked: async () => false },
    sourceReader: { getRow: async () => undefined },
  });
  return { ledger, objectTypes, actionTypes, staging: new InMemoryStagingStore() };
}

function startServer(port: number): void {
  const { ledger, objectTypes } = buildEmptyDefaultLedger();
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', `http://localhost:${port}`);
    res.setHeader('content-type', 'application/json; charset=utf-8');

    if (req.method === 'GET' && url.pathname === '/health') {
      res.writeHead(200);
      res.end(JSON.stringify({ status: 'ok', service: 'visra', role: 'server' }));
      return;
    }

    // Fail-closed auth check on all non-health endpoints (no anonymous / self-declared bypass).
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.writeHead(401);
      res.end(JSON.stringify(err('UNAUTHORIZED', 'Bearer token required (fail-closed)')));
      return;
    }

    // Placeholder token verifier seam — plug signed JWT/HMAC verification before production traffic.
    res.writeHead(501);
    res.end(
      JSON.stringify({
        ok: false,
        error: {
          code: 'UNAUTHORIZED',
          message: 'Configure verified principal token decoder and domain contract registry',
        },
        registeredObjectTypes: objectTypes.size,
        pendingReconcileCheck: ledger.listVisibleReconcileQueue(undefined).length,
      }),
    );
  });

  server.listen(port, () => {
    console.log(`Visra server listening on :${port} (fail-closed mode)`);
  });
}

function startMcpStdio(): void {
  const { ledger, objectTypes } = buildEmptyDefaultLedger();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    let parsed: { id?: JsonValue; method?: string; params?: Record<string, unknown> };
    try {
      parsed = JSON.parse(line) as typeof parsed;
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n',
      );
      return;
    }
    if (parsed.method === 'initialize') {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: parsed.id ?? null,
          result: {
            protocolVersion: '2024-11-05',
            serverInfo: { name: 'visra', version: '0.1.0' },
            capabilities: { tools: {} },
          },
        }) + '\n',
      );
      return;
    }
    if (parsed.method === 'tools/list') {
      // Bounded MCP surface: zero raw SQL or unfiltered search({}) tools.
      const tools = Array.from(objectTypes.values()).map((ot) => ({
        name: `search_${ot.typeName.toLowerCase()}`,
        description: `Bounded, visibility-scoped search over ${ot.typeName} (max limit 100)`,
      }));
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: parsed.id ?? null, result: { tools } }) + '\n',
      );
      return;
    }
    if (parsed.method === 'tools/call') {
      const token: DelegatedToken | undefined = undefined;
      if (!token) {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id ?? null,
            result: {
              isError: true,
              content: [{ type: 'text', text: JSON.stringify(err('UNAUTHORIZED', 'Verified MCP principal token required (fail-closed)')) }],
            },
          }) + '\n',
        );
        return;
      }
    }
    // Keep unused helper referenced cleanly while contract registry is empty.
    void buildBoundedSelectSql;
    void ledger;
    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: parsed.id ?? null,
        error: { code: -32601, message: 'Method not found' },
      }) + '\n',
    );
  });
}

function runCli(argv: readonly string[]): void {
  const cmd = argv[0];
  const allowLossy = argv.includes('--allow-lossy');
  if (cmd === 'export-ir') {
    const result = exportContractIr({
      objectTypes: [],
      linkTypes: [],
      actionTypes: [],
      allowLossy,
    });
    if (!result.ok) {
      console.error(JSON.stringify(result.error, null, 2));
      process.exit(1);
    }
    console.log(JSON.stringify(result.value, null, 2));
    return;
  }
  console.log('Usage: visra --role=cli <export-ir [--allow-lossy]>');
}

function runReconciler(): void {
  const intervalMs = Number(process.env['VISRA_RECONCILER_INTERVAL_MS'] ?? '5000');
  const { ledger } = buildEmptyDefaultLedger();
  console.log(`Visra read-only reconciler ready (interval ${intervalMs}ms, zero mutations permitted)`);
  void ledger;
}

const args = process.argv.slice(2);
const role = parseRole(args);
if (role !== 'cli') {
  requireProductionEnv();
}

switch (role) {
  case 'server': {
    const port = Number(process.env['VISRA_PORT'] ?? '8080');
    startServer(port);
    break;
  }
  case 'mcp':
    startMcpStdio();
    break;
  case 'reconciler':
    runReconciler();
    break;
  case 'cli':
    runCli(args.filter((a) => !a.startsWith('--role=')));
    break;
}
