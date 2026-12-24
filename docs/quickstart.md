# Visra Quickstart & Domain Bundle Guide

Visra starts **fail-closed**: you supply PostgreSQL 17 credentials (separate write and `SELECT`-only roles), a 32+ byte HMAC-SHA256 signing key, and a compiled ESM domain bundle via `VISRA_CONTRACT_MODULE`. No default passwords or hardcoded demo objects exist in `src/`.

## 1. Local PostgreSQL 17 Setup

```bash
cp .env.example .env.local
# Edit .env.local with real passwords and a strong signing key:
# openssl rand -base64 32
```

Create two distinct database roles (Visra enforces `I4`/`I5` using a real `SELECT`-only credential for reads and reconciliation):

```sql
CREATE DATABASE visra;
CREATE ROLE visra LOGIN PASSWORD 'REPLACE_WRITE_PASSWORD';
CREATE ROLE visra_ro LOGIN PASSWORD 'REPLACE_RO_PASSWORD';
ALTER DATABASE visra OWNER TO visra;
GRANT ALL ON SCHEMA public TO visra;
GRANT USAGE ON SCHEMA public TO visra_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE visra IN SCHEMA public GRANT SELECT ON TABLES TO visra_ro;
```

Install, migrate, and lock down existing table privileges:

```bash
npm install
npm run build
set -a && source .env.local && set +a
node dist/src/main.js --role=cli migrate
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
  -c "GRANT SELECT ON ALL TABLES IN SCHEMA public TO visra_ro; REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM visra_ro;"
```

*(Alternatively, run `docker compose -f infra/compose/docker-compose.yml up --build` — it runs migrations `001`–`004` and executes `init-ro-role.sh` automatically on first boot.)*

## 2. Write Your Domain Bundle (`VISRA_CONTRACT_MODULE`)

Compile an ESM `.js` module exporting a default `VisraDomainBundle` (validated fail-closed by `src/loader.ts` before the server opens a socket):

```ts
import type { VisraDomainBundle } from './src/loader.js';
import { createHttpAdapter } from './src/adapters/http.js';

const bundle: VisraDomainBundle = {
  name: 'orders-prod',
  objectTypes: [
    {
      typeName: 'Order',
      primaryKey: 'order_id',
      backingTable: 'orders',
      markingFields: ['region', 'classification'],
      fields: {
        order_id: { name: 'order_id', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, isPrimaryKey: true },
        status: { name: 'status', type: 'enum', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true, enumValues: ['pending', 'shipped', 'cancelled'] },
        region: { name: 'region', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
        classification: { name: 'classification', type: 'string', ownership: 'source_backed', trust: 'TRUSTED_STRUCTURED', nullable: false, required: true },
      },
    },
  ],
  linkTypes: [],
  actionTypes: [
    {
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
    },
  ],
  adapters: {
    cancelOrder: createHttpAdapter({
      adapterName: 'erp_orders',
      tier: 'idempotent',
      allowedOrigins: ['https://erp.example.com'],
      writeUrl: 'https://erp.example.com/api/orders/cancel',
      writeHeaders: { authorization: `Bearer ${process.env['ERP_WRITE_TOKEN'] ?? ''}` },
      readUrlTemplate: 'https://erp.example.com/api/orders/{entityId}',
      readHeaders: { authorization: `Bearer ${process.env['ERP_READ_TOKEN'] ?? ''}` },
      supportsNativeCas: false,
    }),
  },
  policies: {
    getPolicy: () => ({
      kind: 'and',
      clauses: [
        { kind: 'eq_attr', column: 'region', principalAttr: 'region' },
        { kind: 'eq_attr', column: 'classification', principalAttr: 'classification' },
      ],
    }),
  },
  createSourceReader: (readOnlyPool) => ({
    getRow: async (_entityType, entityId) => {
      const res = await readOnlyPool.query('SELECT * FROM "orders" WHERE "order_id" = $1', [entityId]);
      return res.rows[0] as Readonly<Record<string, any>> | undefined;
    },
  }),
};

export default bundle;
```

## 3. Mint a Token & Launch the Workspace

```bash
npm run cli -- mint-token \
  --actor=human:ops-1 \
  --roles=ops,visra_operator \
  --ttl-seconds=3600 \
  --attr=region=EU \
  --attr=classification=RESTRICTED

VISRA_CONTRACT_MODULE=./dist/path/to/bundle.js npm start
```

Open `http://127.0.0.1:8080/ui`, paste the signed token (kept strictly in tab memory — never `localStorage` or cookies), and start using **Explorer**, **Actions**, **Pipelines**, **Analytics**, **Assistant**, **Approvals**, **Frozen queue**, **Staging**, and **Audit log**.

## 4. Enable Stage 4 AIP (Optional)

Set these in `.env.local` to turn on the **Assistant** tab (`POST /api/v1/aip/ask`):

```bash
# Cloud provider (gemini | openai | anthropic)
VISRA_AIP_PROVIDER=gemini
VISRA_AIP_API_KEY=your-api-key
# Optional: VISRA_AIP_MODEL=gemini-3.8-flash (or gemini-3.5-flash-lite for lower latency)

# Or local Ollama (no API key needed; explicit http:// origin required)
# VISRA_AIP_PROVIDER=ollama
# VISRA_AIP_MODEL=llama3.2
# VISRA_AIP_ALLOWED_ORIGINS=http://127.0.0.1:11434
```

Every action proposed by the LLM routes through **Approvals** as `PENDING` bound to its exact canonical `planHash`. The model can never execute external mutations directly.
