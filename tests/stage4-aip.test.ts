import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import pg from 'pg';
import type { ActionTypeDef, JsonValue, ObjectTypeDef } from '../src/contract/index.js';
import type { DelegatedToken } from '../src/policy/index.js';
import { signDelegatedToken } from '../src/policy/token.js';
import { asTxPool, PgLedgerStore } from '../src/ledger/pg-store.js';
import { PgApprovalStore } from '../src/ledger/approvals.js';
import { PgStagingStore } from '../src/staging/pg-staging.js';
import { PgOntologyGraph } from '../src/ontology/graph.js';
import { PgPipelineEngine } from '../src/pipelines/index.js';
import {
  createHttpAipClient,
  resolveAipConfigFromEnv,
  validateAipBaseUrl,
  VisraAipEngine,
  type AipProviderClient,
} from '../src/aip/index.js';
import { createVisraHttpHandler } from '../src/main.js';

const WRITE_URL = process.env['VISRA_LIVE_PG_URL'];
const RO_URL = process.env['VISRA_LIVE_PG_RO_URL'];
const SIGNING_KEY = 'stage4-test-signing-key-minimum-32-chars-ok!!';

const ORDER_DEF: ObjectTypeDef = {
  typeName: 'Order',
  primaryKey: 'order_id',
  backingTable: 'visra_s4_orders',
  markingFields: ['region', 'classification'],
  fields: {
    order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
    status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'shipped', 'cancelled'] },
    region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
    classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
};

const CANCEL_ACTION: ActionTypeDef = {
  actionName: 'cancelOrder',
  targetType: 'Order',
  targetParam: 'orderId',
  adapterTier: 'idempotent',
  impact: 'high',
  requiredRoles: ['ops'],
  params: {
    orderId: { name: 'orderId', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
  },
  preconditions: [],
  planEffects: ({ target }) => [
    { kind: 'modify_source', entityType: 'Order', entityId: String(target['order_id']), changes: { status: 'cancelled' } },
  ],
};

const EU_TOKEN: DelegatedToken = {
  tokenId: 'tok_s4_eu',
  actorId: 'human:eu-ops',
  callerChain: ['human:eu-ops'],
  roles: ['ops', 'visra_operator'],
  attributes: { region: 'EU', classification: 'RESTRICTED' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const US_TOKEN: DelegatedToken = {
  tokenId: 'tok_s4_us',
  actorId: 'human:us-ops',
  callerChain: ['human:us-ops'],
  roles: ['ops'],
  attributes: { region: 'US', classification: 'PUBLIC' },
  expiresAtIso: '2030-01-01T00:00:00.000Z',
};

const sharedPolicies = {
  getPolicy: () => ({
    kind: 'and' as const,
    clauses: [
      { kind: 'eq_attr' as const, column: 'region', principalAttr: 'region' },
      { kind: 'eq_attr' as const, column: 'classification', principalAttr: 'classification' },
    ],
  }),
};

test('resolveAipConfigFromEnv and validateAipBaseUrl enforce fail-closed key and SSRF checks', () => {
  const unset = resolveAipConfigFromEnv({});
  assert.equal(unset.ok, true);
  if (unset.ok) assert.equal(unset.value, undefined);

  assert.equal(resolveAipConfigFromEnv({ VISRA_AIP_PROVIDER: 'invalid' }).ok, false);
  assert.equal(resolveAipConfigFromEnv({ VISRA_AIP_PROVIDER: 'gemini' }).ok, false); // missing key

  const gemOk = resolveAipConfigFromEnv({ VISRA_AIP_PROVIDER: 'gemini', VISRA_AIP_API_KEY: 'test-key' });
  assert.equal(gemOk.ok, true);
  if (gemOk.ok) assert.equal(gemOk.value?.model, 'gemini-3.8-flash');

  // http:// blocked unless origin is explicitly allowlisted.
  assert.equal(validateAipBaseUrl('http://169.254.169.254', []).ok, false);
  assert.equal(
    validateAipBaseUrl('http://127.0.0.1:11434', ['http://127.0.0.1:11434']).ok,
    true,
  );
  assert.equal(validateAipBaseUrl('https://api.openai.com', []).ok, true);
  assert.equal(resolveAipConfigFromEnv({ VISRA_AIP_PROVIDER: 'ollama', VISRA_AIP_ALLOWED_ORIGINS: 'http://127.0.0.1:11434' }).ok, true);
});

test('createHttpAipClient speaks Gemini Interactions v1beta, OpenAI, Anthropic, and Ollama REST formats', async () => {
  const seen: { path: string; body: Record<string, unknown>; authHeader: string }[] = [];
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
    const authHeader = String(req.headers['x-goog-api-key'] ?? req.headers['authorization'] ?? req.headers['x-api-key'] ?? '');
    seen.push({ path: req.url ?? '', body, authHeader });
    res.writeHead(200, { 'content-type': 'application/json' });

    if (req.url === '/v1beta/interactions') {
      if (!body['previous_interaction_id']) {
        res.end(JSON.stringify({ id: 'int_1', steps: [{ type: 'function_call', id: 'fc_1', name: 'aggregate_objects', arguments: { objectType: 'Order', groupBy: 'status' } }] }));
      } else {
        // Real Gemini Interactions v1beta turn-2 response shape (steps[].type === "model_output").
        res.end(JSON.stringify({ id: 'int_2', steps: [{ type: 'model_output', content: [{ type: 'text', text: 'Gemini final answer' }] }] }));
      }
      return;
    }
    if (req.url === '/v1/chat/completions') {
      res.end(JSON.stringify({ choices: [{ message: { content: 'OpenAI answer', tool_calls: [] } }] }));
      return;
    }
    if (req.url === '/v1/messages') {
      res.end(JSON.stringify({ content: [{ type: 'text', text: 'Anthropic answer' }] }));
      return;
    }
    if (req.url === '/api/chat') {
      res.end(JSON.stringify({ message: { content: 'Ollama answer' } }));
      return;
    }
    res.end('{}');
  });

  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Gemini 2-turn tool loop
    const gem = createHttpAipClient({ provider: 'gemini', model: 'gemini-3.8-flash', apiKey: 'gem_k', baseUrl });
    const t1 = await gem.nextTurn({ systemPrompt: 'sys', tools: [], history: [{ role: 'user', text: 'hi' }] });
    assert.equal(t1.ok, true);
    if (t1.ok) {
      assert.equal(t1.value.toolCalls[0]?.name, 'aggregate_objects');
      const t2 = await gem.nextTurn({
        systemPrompt: 'sys',
        tools: [],
        history: [
          { role: 'user', text: 'hi' },
          { role: 'assistant', text: '', toolCalls: t1.value.toolCalls, providerState: t1.value.providerState! },
          { role: 'tool', toolResults: [{ callId: 'fc_1', name: 'aggregate_objects', result: { totalVisibleCount: 3 } }] },
        ],
      });
      assert.equal(t2.ok, true);
      if (t2.ok) assert.equal(t2.value.text, 'Gemini final answer');
    }

    const oai = createHttpAipClient({ provider: 'openai', model: 'gpt-4.1-mini', apiKey: 'oai_k', baseUrl });
    const oaiTurn = await oai.nextTurn({ systemPrompt: 'sys', tools: [], history: [{ role: 'user', text: 'hi' }] });
    assert.equal(oaiTurn.ok && oaiTurn.value.text === 'OpenAI answer', true);

    const ant = createHttpAipClient({ provider: 'anthropic', model: 'claude-sonnet-4-20250514', apiKey: 'ant_k', baseUrl });
    const antTurn = await ant.nextTurn({ systemPrompt: 'sys', tools: [], history: [{ role: 'user', text: 'hi' }] });
    assert.equal(antTurn.ok && antTurn.value.text === 'Anthropic answer', true);

    const oll = createHttpAipClient({ provider: 'ollama', model: 'llama3.2', baseUrl });
    const ollTurn = await oll.nextTurn({ systemPrompt: 'sys', tools: [], history: [{ role: 'user', text: 'hi' }] });
    assert.equal(ollTurn.ok && ollTurn.value.text === 'Ollama answer', true);

    assert.equal(seen[0]?.authHeader, 'gem_k');
    assert.equal(seen[1]?.body['previous_interaction_id'], 'int_1');
    assert.equal(seen[2]?.authHeader, 'Bearer oai_k');
    assert.equal(seen[3]?.authHeader, 'ant_k');
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test(
  'Live PostgreSQL 17 Stage 4 AIP: visibility-scoped read tools, hidden proposal masked, exact planHash approval -> execute',
  { skip: !WRITE_URL || !RO_URL },
  async () => {
    const writePool = new pg.Pool({ connectionString: WRITE_URL });
    const roPool = new pg.Pool({ connectionString: RO_URL });
    const txWrite = asTxPool(writePool);
    let server: http.Server | undefined;
    let serverNoAip: http.Server | undefined;

    try {
      await writePool.query('DROP TABLE IF EXISTS "visra_s4_orders"');
      await writePool.query(
        'TRUNCATE "visra_aip_runs", "visra_approval_requests", "visra_ontology_overlay", "visra_entity_fences", "visra_audit_log", "visra_action_journal", "visra_revoked_tokens"',
      );
      await writePool.query(`
        CREATE TABLE "visra_s4_orders" (
          "order_id" TEXT PRIMARY KEY,
          "status" TEXT NOT NULL,
          "region" TEXT NOT NULL,
          "classification" TEXT NOT NULL
        );
        INSERT INTO "visra_s4_orders" VALUES
          ('O-EU-1', 'pending', 'EU', 'RESTRICTED'),
          ('O-EU-2', 'pending', 'EU', 'RESTRICTED'),
          ('O-EU-3', 'shipped', 'EU', 'RESTRICTED'),
          ('O-US-1', 'pending', 'US', 'PUBLIC');
      `);
      await writePool.query('GRANT SELECT ON "visra_s4_orders" TO visra_ro');

      let externalDispatches = 0;
      const ledger = new PgLedgerStore({
        writePool: txWrite,
        readOnlyPool: roPool,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
        adapters: new Map([
          [
            'cancelOrder',
            {
              adapterName: 's4_erp',
              tier: 'idempotent',
              supportsNativeCas: false,
              applyExternalMutation: async () => {
                externalDispatches += 1;
                return { status: 'acked' };
              },
            },
          ],
        ]),
        policies: sharedPolicies,
        sourceReader: {
          getRow: async (_t: string, id: string): Promise<Readonly<Record<string, JsonValue>> | undefined> => {
            const r = await roPool.query('SELECT * FROM "visra_s4_orders" WHERE "order_id" = $1', [id]);
            return r.rows[0] as Readonly<Record<string, JsonValue>> | undefined;
          },
        },
      });
      const approvals = new PgApprovalStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const staging = new PgStagingStore({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const graph = new PgOntologyGraph({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });
      const pipelines = new PgPipelineEngine({ writePool: txWrite, readOnlyPool: roPool, policies: sharedPolicies });

      let turnIdx = 0;
      const scriptedProvider: AipProviderClient = {
        provider: 'gemini',
        model: 'gemini-3.8-flash',
        async nextTurn({ history }) {
          turnIdx += 1;
          if (turnIdx === 1) {
            return {
              ok: true,
              value: {
                text: '',
                toolCalls: [
                  { id: 'c1', name: 'aggregate_objects', args: { objectType: 'Order', groupBy: 'status' } },
                  { id: 'c2', name: 'propose_action', args: { actionName: 'cancelOrder', params: { orderId: 'O-US-1' }, reason: 'probe hidden' } },
                  { id: 'c3', name: 'propose_action', args: { actionName: 'cancelOrder', params: { orderId: 'O-EU-2' }, reason: 'stockout' } },
                ],
              },
            };
          }
          const lastTool = history[history.length - 1];
          const agg = lastTool?.toolResults?.find((r) => r.callId === 'c1')?.result as { totalVisibleCount: number };
          const hiddenProbe = lastTool?.toolResults?.find((r) => r.callId === 'c2')?.result as { error: string };
          assert.equal(agg.totalVisibleCount, 3, 'AIP must not count hidden US row');
          assert.equal(hiddenProbe.error, 'TARGET_NOT_FOUND', 'AIP must mask hidden US proposal target');
          return {
            ok: true,
            value: { text: 'Found 3 visible EU orders (2 pending). Queued approval for O-EU-2.', toolCalls: [] },
          };
        },
      };

      const aip = new VisraAipEngine({
        providerClient: scriptedProvider,
        ledger,
        approvals,
        graph,
        pipelines,
        objectTypes: new Map([['Order', ORDER_DEF]]),
        actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
        policies: sharedPolicies,
        writePool: txWrite,
        readOnlyPool: roPool,
      });

      server = http.createServer(
        createVisraHttpHandler({
          ledger,
          staging,
          approvals,
          graph,
          pipelines,
          aip,
          objectTypes: new Map([['Order', ORDER_DEF]]),
          actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
          policies: sharedPolicies,
          signingKey: SIGNING_KEY,
          revocation: ledger.getRevocationStore(),
        }),
      );
      serverNoAip = http.createServer(
        createVisraHttpHandler({
          ledger,
          staging,
          approvals,
          objectTypes: new Map([['Order', ORDER_DEF]]),
          actionTypes: new Map([['cancelOrder', CANCEL_ACTION]]),
          policies: sharedPolicies,
          signingKey: SIGNING_KEY,
          revocation: ledger.getRevocationStore(),
        }),
      );
      await Promise.all([
        new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r())),
        new Promise<void>((r) => serverNoAip!.listen(0, '127.0.0.1', () => r())),
      ]);
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const baseNoAip = `http://127.0.0.1:${(serverNoAip.address() as { port: number }).port}`;

      const euTok = signDelegatedToken(EU_TOKEN, SIGNING_KEY);
      const usTok = signDelegatedToken(US_TOKEN, SIGNING_KEY);
      assert.ok(euTok.ok && usTok.ok);
      const euHdr = { authorization: `Bearer ${euTok.value}`, 'content-type': 'application/json' };
      const usHdr = { authorization: `Bearer ${usTok.value}`, 'content-type': 'application/json' };

      // Unconfigured server returns 503 honestly.
      assert.equal(
        (await fetch(`${baseNoAip}/api/v1/aip/ask`, { method: 'POST', headers: euHdr, body: JSON.stringify({ prompt: 'hi' }) })).status,
        503,
      );

      // Schema advertises v0.4.0 + AIP provider metadata (zero secrets).
      const schemaBody = (await (await fetch(`${base}/api/v1/schema`, { headers: euHdr })).json()) as {
        value: { version: string; features: { aip: boolean }; aip: { provider: string; model: string } };
      };
      assert.equal(schemaBody.value.version, '0.6.0');
      assert.equal(schemaBody.value.features.aip, true);
      assert.equal(schemaBody.value.aip.provider, 'gemini');

      // Run AIP investigation.
      const askRes = await fetch(`${base}/api/v1/aip/ask`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({ prompt: 'Summarize pending orders and cancel O-EU-2' }),
      });
      assert.equal(askRes.status, 200);
      const askJson = (await askRes.json()) as {
        value: {
          answer: string;
          steps: { tool: string; ok: boolean }[];
          proposals: { approvalId: string; idempotencyKey: string; planHash: string; entityId: string }[];
        };
      };
      assert.equal(askJson.value.steps.length, 3);
      assert.equal(askJson.value.proposals.length, 1);
      assert.equal(askJson.value.proposals[0]?.entityId, 'O-EU-2');
      // ZERO external mutations executed directly by the LLM!
      assert.equal(externalDispatches, 0);

      // Persisted run visible to EU, hidden from US.
      const euRuns = (await (await fetch(`${base}/api/v1/aip/runs`, { headers: euHdr })).json()) as { value: unknown[] };
      const usRuns = (await (await fetch(`${base}/api/v1/aip/runs`, { headers: usHdr })).json()) as { value: unknown[] };
      assert.equal(euRuns.value.length, 1);
      assert.equal(usRuns.value.length, 0);

      // Human operator approves exact planHash -> executes -> exact hash match -> APPLIED!
      const proposal = askJson.value.proposals[0]!;
      const decideRes = await fetch(`${base}/api/v1/approvals/${proposal.approvalId}/decide`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({ decision: 'APPROVED', decisionNote: 'verified stockout' }),
      });
      assert.equal(decideRes.status, 200);

      const execRes = await fetch(`${base}/api/v1/actions/cancelOrder/execute`, {
        method: 'POST',
        headers: euHdr,
        body: JSON.stringify({
          idempotencyKey: proposal.idempotencyKey,
          params: { orderId: 'O-EU-2' },
          approvalId: proposal.approvalId,
          envelope: { touchedUntrustedFreeText: true, touchedExternalDocs: true, isAgentCaller: true, taintSources: ['aip_llm_agent'] },
        }),
      });
      assert.equal(execRes.status, 200);
      const execJson = (await execRes.json()) as { value: { state: string; taintStatus: string; planHash: string } };
      assert.equal(execJson.value.state, 'APPLIED');
      assert.equal(execJson.value.taintStatus, 'tainted_human_approved');
      assert.equal(execJson.value.planHash, proposal.planHash);
      assert.equal(externalDispatches, 1);
    } finally {
      if (server) await new Promise<void>((r) => server!.close(() => r()));
      if (serverNoAip) await new Promise<void>((r) => serverNoAip!.close(() => r()));
      await writePool.end();
      await roPool.end();
    }
  },
);
