'use strict';

// Minimal Operator Console client.
// Security rules:
//  - Zero innerHTML/insertAdjacentHTML (all server data rendered via textContent).
//  - Token held strictly in JS memory (never localStorage/cookies).
//  - Strict CSP compatible (zero inline scripts or styles).

let activeToken = '';
let activeTab = 'approvals';

const el = (id) => document.getElementById(id);

function mk(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showBanner(msg, kind) {
  const b = el('status-banner');
  b.textContent = msg;
  b.className = `banner ${kind}`;
}

function clearBanner() {
  const b = el('status-banner');
  b.textContent = '';
  b.className = 'banner hidden';
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      accept: 'application/json',
      authorization: `Bearer ${activeToken}`,
      ...(options.body ? { 'content-type': 'application/json' } : {}),
    },
  });
  const data = await res.json().catch(() => ({ ok: false, error: { code: `HTTP_${res.status}`, message: res.statusText } }));
  if (!res.ok || data.ok === false) {
    const code = data?.error?.code || `HTTP_${res.status}`;
    const message = data?.error?.message || res.statusText;
    throw new Error(`${code}: ${message}`);
  }
  return data.value;
}

function setPanelEmpty(panel, message) {
  panel.replaceChildren(mk('div', 'empty-note', message));
}

function renderApprovals(items) {
  const panel = el('panel-approvals');
  el('badge-approvals').textContent = String(items.length);
  if (items.length === 0) {
    setPanelEmpty(panel, 'No pending approval requests visible to your token.');
    return;
  }
  const nodes = items.map((item) => {
    const card = mk('div', 'card');
    const head = mk('div', 'card-head');
    head.append(
      mk('div', 'title', `${item.actionName} → ${item.entityType}:${item.entityId}`),
      mk('span', 'pill warn', item.status),
    );
    const meta = mk('div', 'meta');
    meta.append(
      mk('span', '', `id: ${item.approvalId}`),
      mk('span', '', `requestedBy: ${item.requestedBy}`),
      mk('span', '', `expires: ${item.expiresAtIso}`),
    );
    const taint = mk('div', 'meta');
    taint.append(mk('span', '', `taint: ${(item.taintReasons || []).join(', ') || 'none'}`));
    const pre = mk('pre', '', JSON.stringify({ planHash: item.planHash, diff: item.proposedDiff }, null, 2));

    const controls = mk('div', 'controls');
    const note = mk('input');
    note.type = 'text';
    note.placeholder = 'Optional review note';

    const approveBtn = mk('button', 'btn ok', 'Approve exact planHash');
    approveBtn.type = 'button';
    approveBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/approvals/${encodeURIComponent(item.approvalId)}/decide`, {
          method: 'POST',
          body: JSON.stringify({ decision: 'APPROVED', decisionNote: note.value }),
        });
        showBanner(`Approved ${item.approvalId}`, 'ok');
        await refreshAll();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });

    const rejectBtn = mk('button', 'btn danger', 'Reject');
    rejectBtn.type = 'button';
    rejectBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/approvals/${encodeURIComponent(item.approvalId)}/decide`, {
          method: 'POST',
          body: JSON.stringify({ decision: 'REJECTED', decisionNote: note.value }),
        });
        showBanner(`Rejected ${item.approvalId}`, 'ok');
        await refreshAll();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });

    controls.append(note, approveBtn, rejectBtn);
    card.append(head, meta, taint, pre, controls);
    return card;
  });
  panel.replaceChildren(...nodes);
}

function renderReconcile(items) {
  const panel = el('panel-reconcile');
  el('badge-reconcile').textContent = String(items.length);
  if (items.length === 0) {
    setPanelEmpty(panel, 'No frozen UNKNOWN_OUTCOME or DRIFT_CONFLICT actions visible.');
    return;
  }
  const nodes = items.map((item) => {
    const card = mk('div', 'card');
    const head = mk('div', 'card-head');
    head.append(
      mk('div', 'title', `${item.actionType} → ${item.entityType}:${item.entityId}`),
      mk('span', 'pill danger', item.state),
    );
    const meta = mk('div', 'meta');
    meta.append(
      mk('span', '', `actionId: ${item.actionId}`),
      mk('span', '', `tier: ${item.adapterTier}`),
      mk('span', '', `correlationId: ${item.correlationId || 'none'}`),
    );
    if (item.lastErrorCode || item.lastErrorDetail) {
      card.append(mk('pre', '', `${item.lastErrorCode || ''}: ${item.lastErrorDetail || ''}`));
    }
    const controls = mk('div', 'controls');
    const select = mk('select');
    for (const optVal of ['APPLIED', 'ROLLED_BACK', 'DRIFT_CONFLICT']) {
      const opt = mk('option', '', optVal);
      opt.value = optVal;
      select.append(opt);
    }
    const evidence = mk('input');
    evidence.type = 'text';
    evidence.placeholder = 'Mandatory evidence ref (e.g. receipt/ticket URL)';
    const resolveBtn = mk('button', 'btn primary', 'Resolve & Unlock');
    resolveBtn.type = 'button';
    resolveBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/reconcile-queue/${encodeURIComponent(item.actionId)}/resolve`, {
          method: 'POST',
          body: JSON.stringify({ resolution: select.value, evidenceRef: evidence.value }),
        });
        showBanner(`Resolved ${item.actionId} as ${select.value}`, 'ok');
        await refreshAll();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });
    controls.append(select, evidence, resolveBtn);
    card.append(head, meta, controls);
    return card;
  });
  panel.replaceChildren(...nodes);
}

function renderStaging(items) {
  const panel = el('panel-staging');
  el('badge-staging').textContent = String(items.length);
  if (items.length === 0) {
    setPanelEmpty(panel, 'No unpromoted Zone 1 staging candidates visible.');
    return;
  }
  const nodes = items.map((item) => {
    const card = mk('div', 'card');
    const head = mk('div', 'card-head');
    head.append(
      mk('div', 'title', `${item.stagingId}`),
      mk('span', 'pill warn', item.candidateType),
    );
    const meta = mk('div', 'meta');
    meta.append(
      mk('span', '', `source: ${item.sourceUri}`),
      mk('span', '', `quote: "${item.provenanceQuote}"`),
    );
    const pre = mk('pre', '', JSON.stringify(item.payload, null, 2));

    const controls = mk('div', 'controls');
    const typeInput = mk('input');
    typeInput.type = 'text';
    typeInput.value = item.candidateType;
    typeInput.placeholder = 'Target / renamed type';

    const retypeBtn = mk('button', 'btn', 'Rename Type');
    retypeBtn.type = 'button';
    retypeBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/staging/${encodeURIComponent(item.stagingId)}/retype`, {
          method: 'PATCH',
          body: JSON.stringify({ newCandidateType: typeInput.value }),
        });
        showBanner(`Renamed ${item.stagingId} to ${typeInput.value}`, 'ok');
        await refreshAll();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });

    const promoteBtn = mk('button', 'btn ok', 'Promote to Zone 2');
    promoteBtn.type = 'button';
    promoteBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/staging/${encodeURIComponent(item.stagingId)}/promote`, {
          method: 'POST',
          body: JSON.stringify({ targetType: typeInput.value, isAgentCaller: false }),
        });
        showBanner(`Promoted ${item.stagingId} as ${typeInput.value}`, 'ok');
        await refreshAll();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });

    controls.append(typeInput, retypeBtn, promoteBtn);
    card.append(head, meta, pre, controls);
    return card;
  });
  panel.replaceChildren(...nodes);
}

function renderAudit(items) {
  const panel = el('panel-audit');
  if (items.length === 0) {
    setPanelEmpty(panel, 'No audit entries visible to your token.');
    return;
  }
  const nodes = items.map((entry) => {
    const card = mk('div', 'card');
    const head = mk('div', 'card-head');
    head.append(
      mk('div', 'title', `${entry.eventType} · ${entry.actionType}`),
      mk('span', `pill ${entry.outcomeState === 'APPLIED' ? 'ok' : entry.outcomeState === 'REJECTED' ? 'danger' : 'warn'}`, entry.outcomeState),
    );
    const meta = mk('div', 'meta');
    meta.append(
      mk('span', '', `actor: ${entry.actorId}`),
      mk('span', '', `entity: ${entry.entityType || '-'}:${entry.entityId || '-'}`),
      mk('span', '', `at: ${entry.recordedAtIso}`),
    );
    card.append(head, meta, mk('pre', '', JSON.stringify(entry.detail || {}, null, 2)));
    return card;
  });
  panel.replaceChildren(...nodes);
}

async function refreshAll() {
  if (!activeToken) return;
  try {
    const [approvals, reconcile, staging, audit] = await Promise.all([
      api('/api/v1/approvals'),
      api('/api/v1/reconcile-queue'),
      api('/api/v1/staging'),
      api('/api/v1/audit'),
    ]);
    renderApprovals(approvals || []);
    renderReconcile(reconcile || []);
    renderStaging(staging || []);
    renderAudit(audit || []);
  } catch (e) {
    showBanner(e.message, 'err');
  }
}

function switchTab(tab) {
  activeTab = tab;
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  for (const name of ['approvals', 'reconcile', 'staging', 'audit']) {
    el(`panel-${name}`).classList.toggle('hidden', name !== tab);
  }
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

el('auth-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const value = el('token-input').value.trim();
  if (!value) {
    showBanner('Paste a signed Bearer token first.', 'err');
    return;
  }
  activeToken = value;
  clearBanner();
  el('auth-empty').classList.add('hidden');
  el('console').classList.remove('hidden');
  el('disconnect-btn').classList.remove('hidden');
  el('token-input').value = '';
  await refreshAll();
  switchTab(activeTab);
});

el('disconnect-btn').addEventListener('click', () => {
  activeToken = '';
  el('console').classList.add('hidden');
  el('auth-empty').classList.remove('hidden');
  el('disconnect-btn').classList.add('hidden');
  for (const name of ['approvals', 'reconcile', 'staging', 'audit']) {
    el(`panel-${name}`).replaceChildren();
  }
  el('badge-approvals').textContent = '0';
  el('badge-reconcile').textContent = '0';
  el('badge-staging').textContent = '0';
  clearBanner();
});

el('refresh-btn').addEventListener('click', () => {
  clearBanner();
  void refreshAll();
});
