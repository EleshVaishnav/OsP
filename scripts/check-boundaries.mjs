/**
 * Enforces ADR-0004 & ARCHITECTURE.md repo rules:
 * 1. Zero 0-byte placeholder files anywhere in repo.
 * 2. Zero eval / exec / new Function in src/.
 * 3. Zero I/O or external imports in src/contract/.
 * 4. Strict acyclic internal module DAG under src/.
 */

import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const SRC = path.join(ROOT, 'src');

const ALLOWED_IMPORTS = {
  contract: new Set([]),
  observability: new Set([]),
  storage: new Set(['contract']),
  policy: new Set(['contract']),
  taint: new Set(['contract']),
  staging: new Set(['contract', 'taint', 'policy']),
  query: new Set(['contract', 'policy']),
  adapters: new Set(['contract', 'policy']),
  export: new Set(['contract']),
  ledger: new Set(['contract', 'policy', 'taint', 'adapters']),
  cluster: new Set(['contract', 'policy', 'ledger']),
  ontology: new Set(['contract', 'policy', 'ledger']),
  pipelines: new Set(['contract', 'policy', 'query', 'ledger', 'storage']),
  lakehouse: new Set(['contract']),
  views: new Set(['contract', 'policy', 'ledger']),
  scaffold: new Set(['contract']),
  aip: new Set(['contract', 'policy', 'query', 'adapters', 'ledger', 'ontology', 'pipelines']),
  loader: new Set(['contract', 'policy', 'adapters', 'ledger']),
  main: new Set([
    'contract',
    'policy',
    'taint',
    'staging',
    'query',
    'ledger',
    'cluster',
    'observability',
    'storage',
    'ontology',
    'pipelines',
    'lakehouse',
    'views',
    'scaffold',
    'aip',
    'adapters',
    'export',
    'loader',
  ]),
};

const errors = [];

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

// 1. Zero 0-byte files.
for (const file of walk(ROOT)) {
  const st = fs.statSync(file);
  if (st.size === 0) {
    errors.push(`EMPTY_FILE: ${path.relative(ROOT, file)} is 0 bytes`);
  }
}

// 2–4. Check src/ imports & banned dynamic code execution.
if (fs.existsSync(SRC)) {
  const importRegex = /(?:from|import)\s+['"]([^'"]+)['"]/g;
  const bannedExec = /\b(eval|Function)\s*\(|child_process|\bexec\s*\(/;

  for (const file of walk(SRC)) {
    if (!file.endsWith('.ts')) continue;
    const rel = path.relative(SRC, file);
    const parts = rel.split(path.sep);
    const mod =
      parts.length === 1 && parts[0] === 'main.ts'
        ? 'main'
        : parts.length === 1 && parts[0] === 'loader.ts'
          ? 'loader'
          : parts[0];
    const allowed = ALLOWED_IMPORTS[mod];
    if (!allowed) {
      errors.push(`UNKNOWN_MODULE: src/${rel} is outside the approved module DAG`);
      continue;
    }

    const content = fs.readFileSync(file, 'utf8');
    // Strip single-line and block comments before checking banned tokens.
    const stripped = content
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');

    if (bannedExec.test(stripped)) {
      errors.push(`BANNED_DYNAMIC_EXEC: src/${rel} references eval/Function/exec/child_process`);
    }

    let match;
    while ((match = importRegex.exec(stripped)) !== null) {
      const target = match[1];
      if (mod === 'contract') {
        errors.push(`CONTRACT_IO_VIOLATION: src/${rel} imports "${target}" (src/contract must have zero imports)`);
        continue;
      }
      if (target.startsWith('.')) {
        const resolved = path.resolve(path.dirname(file), target);
        const relTarget = path.relative(SRC, resolved);
        const targetMod = relTarget.split(path.sep)[0].replace(/\.js$/, '');
        if (targetMod !== mod && !allowed.has(targetMod)) {
          errors.push(`DAG_VIOLATION: src/${mod} -> src/${targetMod} is forbidden (${rel})`);
        }
      }
    }
  }
}

if (errors.length > 0) {
  console.error('Boundary checks FAILED:\n' + errors.map((e) => `  - ${e}`).join('\n'));
  process.exit(1);
}
console.log('Boundary checks passed: 0 empty files, 0 dynamic exec, acyclic DAG verified.');
