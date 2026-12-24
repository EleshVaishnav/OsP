# Visra Quickstart & Domain Bundle Guide

Visra starts **fail-closed**: you supply PostgreSQL 17 credentials (separate write and `SELECT`-only roles), a 32+ byte HMAC-SHA256 signing key, and an ESM domain bundle via `VISRA_CONTRACT_MODULE`. No default passwords or hardcoded demo objects exist inside `src/`.

## Fastest Start (3 Minutes)

```bash
git clone https://github.com/EleshVaishnav/Visra.git
cd Visra
npm install && npm run build

# Generate a real standalone domain bundle + schema.sql outside src/
node dist/src/main.js --role=cli init ./my-domain
```

That creates:
- `./my-domain/bundle.mjs` — valid ESM `VisraDomainBundle` (passes fail-closed validation out of the box)
- `./my-domain/schema.sql` — creates the `work_items` backing table and grants `SELECT` to `visra_ro`
- `./my-domain/README.md` — copy-paste commands for migrate, token minting, and startup

## 1. Local PostgreSQL 17 Setup

```bash
cp .env.example .env.local
# Edit .env.local with real passwords and a strong signing key:
# openssl rand -base64 32
```

Create two distinct database roles (Visra enforces `I4`/`I5` using a real `SELECT`-only credential for reads, connectors, and reconciliation):

```sql
CREATE DATABASE visra;
CREATE ROLE visra LOGIN PASSWORD 'REPLACE_WRITE_PASSWORD';
CREATE ROLE visra_ro LOGIN PASSWORD 'REPLACE_RO_PASSWORD';
ALTER DATABASE visra OWNER TO visra;
GRANT ALL ON SCHEMA public TO visra;
GRANT USAGE ON SCHEMA public TO visra_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE visra IN SCHEMA public GRANT SELECT ON TABLES TO visra_ro;
```

Apply all core migrations (`001`–`005`), lock down existing table privileges, and apply your domain table SQL:

```bash
set -a && source .env.local && set +a
node dist/src/main.js --role=cli migrate
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
  -c "GRANT SELECT ON ALL TABLES IN SCHEMA public TO visra_ro; REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM visra_ro;"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f ./my-domain/schema.sql
```

*(Or run `docker compose -f infra/compose/docker-compose.yml up --build` — it runs migrations `001`–`005` and executes `init-ro-role.sh` automatically on first boot.)*

## 2. Connecting External Systems (`adapters`)

Inside `bundle.mjs`, `adapters` must be a **`Map` (`ReadonlyMap<string, AdapterSpec>`)** keyed by `actionName`:

```ts
import { createHttpAdapter } from './dist/src/adapters/http.js';

const adapters = new Map([
  [
    'cancelOrder',
    createHttpAdapter({
      adapterName: 'erp_orders',
      tier: 'idempotent',
      allowedOrigins: ['https://erp.example.com'],
      writeUrl: 'https://erp.example.com/api/orders/cancel',
      writeHeaders: { authorization: `Bearer ${process.env['ERP_WRITE_TOKEN'] ?? ''}` },
      readUrlTemplate: 'https://erp.example.com/api/orders/{entityId}',
      readHeaders: { authorization: `Bearer ${process.env['ERP_READ_TOKEN'] ?? ''}` },
      supportsNativeCas: false,
    }),
  ],
]);
```

Actions with `adapterTier: 'local_only'` only write to Visra's Postgres ontology overlay and require no entry in `adapters`.

## 3. Mint a Token & Launch the Workspace

```bash
node dist/src/main.js --role=cli mint-token \
  --actor=human:ops-1 \
  --roles=ops,visra_operator \
  --ttl-seconds=3600 \
  --attr=region=EU \
  --attr=classification=RESTRICTED

VISRA_CONTRACT_MODULE=./my-domain/bundle.mjs npm start
```

Open `http://127.0.0.1:8080/ui`, paste the signed token (held strictly in tab memory — never `localStorage` or cookies), and explore **Explorer** (clickable multi-hop graph + Saved views), **Actions**, **Pipelines** (CSV, SSRF-guarded REST JSON, and read-only Postgres table snapshots), **Analytics** (with Saved views), **Assistant**, **Approvals**, **Frozen queue**, **Staging**, and **Audit log**.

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
