'use strict';

// Visra Foundry Workspace UI (Stage 3).
// Security invariants:
//  - Zero innerHTML / outerHTML / insertAdjacentHTML (all data rendered via textContent).
//  - Token held strictly in JS tab memory (never localStorage or cookies).
//  - Strict CSP compatible (zero inline scripts, zero inline style attributes).

const SVG_NS = 'http://www.w3.org/2000/svg';

const VIEW_META = {
  explorer: {
    title: 'Explorer',
    subtitle: 'Browse visible ontology objects, inspect fields, and trace linked records.',
  },
  actions: {
    title: 'Actions',
    subtitle: 'Run governed schema-driven mutations with idempotency keys and approval checks.',
  },
  pipelines: {
    title: 'Pipelines',
    subtitle: 'Ingest CSV or allowlisted REST JSON, run read-only SQL transforms, and inspect lineage.',
  },
  analytics: {
    title: 'Analytics',
    subtitle: 'Count and compare visible object or dataset groups using the read-only role.',
  },
  assistant: {
    title: 'Assistant',
    subtitle: 'Investigate visible ontology data with bounded tools and queue human-reviewed action proposals.',
  },
  approvals: {
    title: 'Approvals',
    subtitle: 'Review tainted or high-impact proposals bound to their exact plan hash.',
  },
  reconcile: {
    title: 'Frozen queue',
    subtitle: 'Resolve uncertain external writes with evidence before releasing entity write fences.',
  },
  staging: {
    title: 'Staging',
    subtitle: 'Retype Zone 1 drafts freely, then promote validated records into Zone 2.',
  },
  audit: {
    title: 'Audit log',
    subtitle: 'Inspect visible action, approval, and promotion history.',
  },
};

const state = {
  token: '',
  activeTab: 'explorer',
  schema: null,
  selectedType: '',
  searchRows: [],
  searchTotal: 0,
  selectedRow: null,
  bfsResult: null,
  bfsCenter: null,
  filterField: '',
  filterOp: 'eq',
  filterValue: '',
  filterLimit: 50,
  savedViews: [],
  singleHopLinks: [],
  lastLinkName: '',
  selectedAction: '',
  actionResult: null,
  ingestMode: 'csv',
  datasets: [],
  pipelines: [],
  runs: [],
  lineage: { nodes: [], edges: [] },
  datasetPreview: null,
  analyticsMode: 'object',
  analyticsTarget: '',
  analyticsColumn: '',
  analyticsData: null,
  aipRuns: [],
  aipActiveRun: null,
  aipPending: false,
  approvals: [],
  reconcile: [],
  staging: [],
  audit: [],
};

const el = (id) => document.getElementById(id);

function mkField(id, labelText, input) {
  input.id = id;
  input.name = id;
  const row = mk('div', 'field-row');
  const lbl = mk('label', '', labelText);
  lbl.setAttribute('for', id);
  row.append(lbl, input);
  return row;
}

function appendEdgeLabel(svg, x, y, text) {
  const safe = String(text || '');
  const pillW = Math.max(46, safe.length * 6.2 + 12);
  svg.append(
    mkSvg('rect', {
      x: Math.round(x - pillW / 2),
      y: Math.round(y - 9),
      width: Math.round(pillW),
      height: 15,
      rx: 7,
      class: 'graph-edge-bg',
    }),
  );
  const lbl = mkSvg('text', { x, y: y + 2, 'text-anchor': 'middle', class: 'graph-edge-label' });
  lbl.textContent = safe;
  svg.append(lbl);
}

function lineageDisplayName(node) {
  if (node.kind === 'dataset') {
    const ds = state.datasets.find((d) => d.datasetId === node.id);
    if (ds) return ds.name;
  }
  if (node.kind === 'pipeline') {
    const pip = state.pipelines.find((p) => p.pipelineId === node.id);
    if (pip) return pip.name;
  }
  if (node.kind === 'source') {
    return String(node.id).replace(/^src_(csv|rest)_/, '');
  }
  return String(node.id).slice(0, 20);
}

function mk(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function mkSvg(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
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

function defaultMarkingsJson() {
  const attrs = state.schema?.actor?.attributes || {};
  return JSON.stringify(attrs);
}

function randomKey(prefix) {
  const rand = typeof crypto !== 'undefined' && crypto.randomUUID
    ? crypto.randomUUID().slice(0, 8)
    : String(Date.now());
  return `${prefix}_${rand}`;
}

function parseJsonInput(raw, fallback) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return fallback;
  return JSON.parse(trimmed);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      accept: 'application/json',
      authorization: `Bearer ${state.token}`,
      ...(options.body ? { 'content-type': 'application/json' } : {}),
    },
  });
  const data = await res.json().catch(() => ({
    ok: false,
    error: { code: `HTTP_${res.status}`, message: res.statusText || 'Request failed' },
  }));
  if (!res.ok || data.ok === false) {
    const code = data?.error?.code || `HTTP_${res.status}`;
    const message = data?.error?.message || res.statusText || 'Request failed';
    throw new Error(`${code}: ${message}`);
  }
  return data.value;
}

function findObjectDef(typeName) {
  return (state.schema?.objectTypes || []).find((ot) => ot.typeName === typeName) || null;
}

function findActionDef(actionName) {
  return (state.schema?.actionTypes || []).find((at) => at.actionName === actionName) || null;
}

function badgeClassForState(value) {
  if (value === 'APPLIED' || value === 'SUCCEEDED' || value === 'APPROVED') return 'ok';
  if (value === 'REJECTED' || value === 'FAILED' || value === 'UNKNOWN_OUTCOME' || value === 'DRIFT_CONFLICT') return 'danger';
  return 'warn';
}

/* ================================================================
   1. EXPLORER (Objects, Fields, Links & Interactive SVG BFS Graph)
   ================================================================ */
async function runObjectSearch(filterOpts) {
  if (!state.selectedType) return;
  const body = {
    filters: filterOpts?.filters || [],
    limit: filterOpts?.limit || 50,
    includePendingLockHint: true,
  };
  const result = await api(`/api/v1/objects/${encodeURIComponent(state.selectedType)}/search`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
  state.searchRows = result.items || [];
  state.searchTotal = Number(result.totalVisibleCount ?? state.searchRows.length);
  const ot = findObjectDef(state.selectedType);
  if (ot && state.selectedRow) {
    const pk = state.selectedRow[ot.primaryKey];
    const match = state.searchRows.find((r) => r[ot.primaryKey] === pk) || null;
    state.selectedRow = match;
  }
  renderExplorer();
}

function buildBfsGraphSvg(result, startType, startId) {
  const wrap = mk('div', 'svg-viewport');
  const nodes = result?.nodes || [];
  const edges = result?.edges || [];
  if (nodes.length === 0) {
    wrap.append(mk('div', 'muted', 'No linked nodes visible from this object.'));
    return wrap;
  }

  const byDepth = new Map();
  for (const n of nodes) {
    const d = Number(n.depth || 0);
    if (!byDepth.has(d)) byDepth.set(d, []);
    byDepth.get(d).push(n);
  }
  const depths = Array.from(byDepth.keys()).sort((a, b) => a - b);
  const maxRows = Math.max(...depths.map((d) => byDepth.get(d).length), 1);
  const nodeW = 136;
  const nodeH = 44;
  const colGap = 210;
  const rowGap = 68;
  const padX = 14;
  const padY = 18;
  const svgW = Math.max(depths.length * colGap - (colGap - nodeW) + padX * 2, 320);
  const svgH = Math.max(maxRows * rowGap - (rowGap - nodeH) + padY * 2, 110);

  const svg = mkSvg('svg', { width: svgW, height: svgH, viewBox: `0 0 ${svgW} ${svgH}`, class: 'svg-canvas' });
  const pos = new Map();
  depths.forEach((depth, colIdx) => {
    const colNodes = byDepth.get(depth);
    const totalColH = colNodes.length * rowGap - (rowGap - nodeH);
    const startY = Math.round((svgH - totalColH) / 2);
    colNodes.forEach((n, rowIdx) => {
      pos.set(`${n.entityType}\0${n.entityId}`, {
        x: padX + colIdx * colGap,
        y: startY + rowIdx * rowGap,
      });
    });
  });

  for (const e of edges) {
    const p1 = pos.get(`${e.fromType}\0${e.fromId}`);
    const p2 = pos.get(`${e.toType}\0${e.toId}`);
    if (!p1 || !p2) continue;
    const x1 = p1.x + nodeW;
    const y1 = p1.y + nodeH / 2;
    const x2 = p2.x;
    const y2 = p2.y + nodeH / 2;
    const mx = (x1 + x2) / 2;
    svg.append(mkSvg('path', { d: `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`, class: 'graph-edge' }));
    appendEdgeLabel(svg, mx, (y1 + y2) / 2, e.linkName);
  }

  for (const n of nodes) {
    const p = pos.get(`${n.entityType}\0${n.entityId}`);
    if (!p) continue;
    const isCenter = n.entityType === startType && n.entityId === startId;
    const g = mkSvg('g', {
      class: `bfs-node ${isCenter ? 'center' : 'peer clickable'}`,
      ...(isCenter ? {} : { role: 'button', tabindex: '0', 'aria-label': `Pivot graph to ${n.entityType}:${n.entityId}` }),
    });
    const title = mkSvg('title');
    title.textContent = isCenter ? `${n.entityType}:${n.entityId} (current focus)` : `Click to pivot graph to ${n.entityType}:${n.entityId}`;
    g.append(title);
    g.append(mkSvg('rect', { x: p.x, y: p.y, width: nodeW, height: nodeH, rx: 6 }));
    const t1 = mkSvg('text', { x: p.x + 10, y: p.y + 18, class: 'node-text' });
    t1.textContent = n.entityType;
    const t2 = mkSvg('text', { x: p.x + 10, y: p.y + 34, class: 'node-subtext' });
    t2.textContent = String(n.entityId).slice(0, 18);
    g.append(t1, t2);
    if (!isCenter && state.schema?.features?.graph) {
      const pivot = async () => {
        try {
          clearBanner();
          const depthEl = el('bfs-depth');
          const depthVal = depthEl ? Number(depthEl.value) || 2 : 2;
          state.bfsCenter = { entityType: n.entityType, entityId: String(n.entityId) };
          state.bfsResult = await api('/api/v1/ontology/traverse', {
            method: 'POST',
            body: JSON.stringify({
              startType: n.entityType,
              startId: String(n.entityId),
              maxDepth: depthVal,
              maxNodes: 50,
            }),
          });
          if (n.entityType === state.selectedType) {
            const curDef = findObjectDef(state.selectedType);
            const foundRow = curDef
              ? state.searchRows.find((r) => String(r[curDef.primaryKey]) === String(n.entityId))
              : null;
            if (foundRow) state.selectedRow = foundRow;
          }
          showBanner(`Graph pivoted to ${n.entityType}:${n.entityId}`, 'ok');
          renderExplorer();
        } catch (err2) {
          showBanner(err2.message, 'err');
        }
      };
      g.addEventListener('click', pivot);
      g.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          void pivot();
        }
      });
    }
    svg.append(g);
  }

  wrap.append(svg);
  return wrap;
}

function renderExplorer() {
  const panel = el('panel-explorer');
  const objectTypes = state.schema?.objectTypes || [];
  if (objectTypes.length === 0) {
    panel.replaceChildren(mk('div', 'empty-note', 'No object types registered in this domain bundle.'));
    return;
  }
  if (!state.selectedType || !findObjectDef(state.selectedType)) {
    state.selectedType = objectTypes[0].typeName;
  }
  const ot = findObjectDef(state.selectedType);
  const fields = ot.fields || [];

  // Filter sheet
  const filterSheet = mk('div', 'sheet');
  const toolbar = mk('div', 'toolbar');

  const typeSelect = mk('select');
  typeSelect.id = 'explorer-type';
  typeSelect.name = 'explorer-type';
  typeSelect.setAttribute('aria-label', 'Object type');
  for (const t of objectTypes) {
    const opt = mk('option', '', t.typeName);
    opt.value = t.typeName;
    if (t.typeName === state.selectedType) opt.selected = true;
    typeSelect.append(opt);
  }
  typeSelect.addEventListener('change', async () => {
    state.selectedType = typeSelect.value;
    state.selectedRow = null;
    state.bfsResult = null;
    state.singleHopLinks = [];
    try {
      await runObjectSearch();
    } catch (e) {
      showBanner(e.message, 'err');
    }
  });

  const fieldSelect = mk('select');
  fieldSelect.id = 'explorer-filter-field';
  fieldSelect.name = 'explorer-filter-field';
  fieldSelect.setAttribute('aria-label', 'Filter field');
  const blankField = mk('option', '', 'All fields');
  blankField.value = '';
  fieldSelect.append(blankField);
  for (const f of fields) {
    const opt = mk('option', '', f.name);
    opt.value = f.name;
    if (f.name === state.filterField) opt.selected = true;
    fieldSelect.append(opt);
  }

  const opSelect = mk('select');
  opSelect.id = 'explorer-filter-op';
  opSelect.name = 'explorer-filter-op';
  opSelect.setAttribute('aria-label', 'Filter operator');
  for (const op of ['eq', 'neq', 'gt', 'gte', 'lt', 'lte']) {
    const opt = mk('option', '', op);
    opt.value = op;
    if (op === state.filterOp) opt.selected = true;
    opSelect.append(opt);
  }

  const valInput = mk('input');
  valInput.id = 'explorer-filter-value';
  valInput.name = 'explorer-filter-value';
  valInput.type = 'text';
  valInput.value = state.filterValue;
  valInput.placeholder = 'Filter value';
  valInput.setAttribute('aria-label', 'Filter value');

  const limitInput = mk('input');
  limitInput.id = 'explorer-filter-limit';
  limitInput.name = 'explorer-filter-limit';
  limitInput.type = 'number';
  limitInput.min = '1';
  limitInput.max = '100';
  limitInput.value = String(state.filterLimit || 50);
  limitInput.setAttribute('aria-label', 'Row limit');

  const searchBtn = mk('button', 'btn primary', 'Search');
  searchBtn.type = 'button';
  searchBtn.addEventListener('click', async () => {
    state.filterField = fieldSelect.value;
    state.filterOp = opSelect.value;
    state.filterValue = valInput.value;
    state.filterLimit = Math.max(1, Math.min(100, Number(limitInput.value) || 50));
    const filters = [];
    if (state.filterField && state.filterValue !== '') {
      filters.push({ field: state.filterField, op: state.filterOp, value: state.filterValue });
    }
    try {
      clearBanner();
      await runObjectSearch({ filters, limit: state.filterLimit });
    } catch (e) {
      showBanner(e.message, 'err');
    }
  });

  toolbar.append(typeSelect, fieldSelect, opSelect, valInput, limitInput, searchBtn, mk('span', 'spacer'), mk('span', 'muted', `${state.searchTotal} visible`));
  filterSheet.append(toolbar);

  if (state.schema?.features?.views) {
    const viewBar = mk('div', 'saved-bar');
    const saveName = mk('input');
    saveName.id = 'explorer-view-name';
    saveName.name = 'explorer-view-name';
    saveName.type = 'text';
    saveName.placeholder = 'Save current filter as view...';
    saveName.setAttribute('aria-label', 'Explorer saved view name');
    const saveBtn = mk('button', 'btn small', 'Save view');
    saveBtn.type = 'button';
    saveBtn.addEventListener('click', async () => {
      const name = saveName.value.trim();
      if (!name) {
        showBanner('Enter a name for this saved view first.', 'err');
        return;
      }
      try {
        await api('/api/v1/views', {
          method: 'POST',
          body: JSON.stringify({
            name,
            kind: 'explorer',
            config: {
              objectType: state.selectedType,
              field: fieldSelect.value,
              op: opSelect.value,
              value: valInput.value,
              limit: Math.max(1, Math.min(100, Number(limitInput.value) || 50)),
            },
            visibilityMarkings: parseJsonInput(defaultMarkingsJson(), {}),
          }),
        });
        showBanner(`Saved Explorer view "${name}"`, 'ok');
        await refreshSavedViews();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });
    const chips = mk('div', 'chip-list');
    for (const v of state.savedViews.filter((sv) => sv.kind === 'explorer')) {
      const chip = mk('div', 'view-chip');
      const loadBtn = mk('button', 'chip-load', v.name);
      loadBtn.type = 'button';
      loadBtn.addEventListener('click', async () => {
        const cfg = v.config || {};
        state.selectedType = String(cfg.objectType || state.selectedType);
        state.filterField = String(cfg.field || '');
        state.filterOp = String(cfg.op || 'eq');
        state.filterValue = String(cfg.value || '');
        state.filterLimit = Number(cfg.limit || 50);
        state.selectedRow = null;
        state.bfsResult = null;
        state.bfsCenter = null;
        const filters = state.filterField && state.filterValue !== ''
          ? [{ field: state.filterField, op: state.filterOp, value: state.filterValue }]
          : [];
        try {
          await runObjectSearch({ filters, limit: state.filterLimit });
          showBanner(`Loaded view "${v.name}"`, 'ok');
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      const delBtn = mk('button', 'chip-del', '×');
      delBtn.type = 'button';
      delBtn.setAttribute('aria-label', `Delete saved view ${v.name}`);
      delBtn.addEventListener('click', async () => {
        try {
          await api(`/api/v1/views/${encodeURIComponent(v.viewId)}`, { method: 'DELETE' });
          await refreshSavedViews();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      chip.append(loadBtn, delBtn);
      chips.append(chip);
    }
    viewBar.append(saveName, saveBtn, chips);
    filterSheet.append(viewBar);
  }

  // Split view: table + inspector
  const split = mk('div', 'split-grid');

  // Table sheet
  const tableSheet = mk('div', 'sheet');
  const tableHead = mk('div', 'sheet-head');
  tableHead.append(mk('div', 'sheet-title', ot.typeName));
  tableSheet.append(tableHead);
  if (state.searchRows.length === 0) {
    tableSheet.append(mk('div', 'empty-note', 'No visible records match this filter.'));
  } else {
    const wrap = mk('div', 'table-wrap');
    const table = mk('table');
    const thead = mk('thead');
    const headRow = mk('tr');
    const colNames = fields.map((f) => f.name);
    for (const c of colNames) headRow.append(mk('th', '', c));
    headRow.append(mk('th', '', 'Lock'));
    thead.append(headRow);

    const tbody = mk('tbody');
    for (const row of state.searchRows) {
      const tr = mk('tr', 'clickable');
      if (state.selectedRow && state.selectedRow[ot.primaryKey] === row[ot.primaryKey]) {
        tr.classList.add('selected');
      }
      for (const c of colNames) {
        const val = row[c];
        tr.append(mk('td', c === ot.primaryKey ? 'mono' : '', val === null || val === undefined ? '—' : String(val)));
      }
      const lockCell = mk('td');
      lockCell.append(
        row.pending_lock
          ? mk('span', 'pill danger', 'Fenced')
          : mk('span', 'pill ok', 'Clear'),
      );
      tr.append(lockCell);
      tr.addEventListener('click', () => {
        state.selectedRow = row;
        state.bfsResult = null;
        state.bfsCenter = null;
        state.singleHopLinks = [];
        renderExplorer();
      });
      tbody.append(tr);
    }
    table.append(thead, tbody);
    wrap.append(table);
    tableSheet.append(wrap);
  }

  // Inspector sheet
  const inspector = mk('div', 'sheet stack');
  if (!state.selectedRow) {
    inspector.append(mk('div', 'sheet-title', 'Inspector'));
    inspector.append(mk('p', 'muted', 'Select a row in the table to inspect properties, create or delete links, and explore multi-hop connections.'));
  } else {
    const pkVal = String(state.selectedRow[ot.primaryKey]);
    const head = mk('div', 'sheet-head');
    head.append(mk('div', 'sheet-title', `${ot.typeName} · ${pkVal}`));
    if (state.selectedRow.pending_lock) head.append(mk('span', 'pill danger', 'Write fenced'));
    inspector.append(head);

    const kvWrap = mk('div', 'table-wrap');
    const kv = mk('table', 'kv-table');
    const kvBody = mk('tbody');
    for (const f of fields) {
      const tr = mk('tr');
      tr.append(mk('th', '', f.name));
      const v = state.selectedRow[f.name];
      tr.append(mk('td', 'mono', v === null || v === undefined ? '—' : String(v)));
      kvBody.append(tr);
    }
    kv.append(kvBody);
    kvWrap.append(kv);
    inspector.append(kvWrap);

    if (state.schema?.features?.graph) {
      // Multi-hop BFS explorer
      const bfsBox = mk('div', 'sheet');
      const bfsHead = mk('div', 'sheet-head');
      bfsHead.append(mk('div', 'sheet-title', 'Relationship graph'));
      const depthSelect = mk('select');
      depthSelect.id = 'bfs-depth';
      depthSelect.name = 'bfs-depth';
      depthSelect.setAttribute('aria-label', 'Traversal depth');
      for (const d of [1, 2, 3, 4]) {
        const opt = mk('option', '', `Depth ${d}`);
        opt.value = String(d);
        if (d === 2) opt.selected = true;
        depthSelect.append(opt);
      }
      const bfsBtn = mk('button', 'btn primary small', 'Explore graph');
      bfsBtn.type = 'button';
      bfsBtn.addEventListener('click', async () => {
        try {
          clearBanner();
          state.bfsResult = await api('/api/v1/ontology/traverse', {
            method: 'POST',
            body: JSON.stringify({
              startType: ot.typeName,
              startId: pkVal,
              maxDepth: Number(depthSelect.value),
              maxNodes: 50,
            }),
          });
          renderExplorer();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      const bfsTools = mk('div', 'btn-row');
      bfsTools.append(depthSelect, bfsBtn);
      bfsHead.append(bfsTools);
      bfsBox.append(bfsHead);
      if (state.bfsResult) {
        const focusType = state.bfsCenter ? state.bfsCenter.entityType : ot.typeName;
        const focusId = state.bfsCenter ? state.bfsCenter.entityId : pkVal;
        bfsBox.append(buildBfsGraphSvg(state.bfsResult, focusType, focusId));
        bfsBox.append(mk('div', 'muted', 'Tip: click any neighboring node to pivot the relationship graph.'));
        const edgeList = state.bfsResult.edges || [];
        if (edgeList.length > 0) {
          const tblWrap = mk('div', 'table-wrap');
          const tbl = mk('table');
          const tb = mk('tbody');
          for (const e of edgeList) {
            const tr = mk('tr');
            tr.append(
              mk('td', 'mono', e.linkName),
              mk('td', 'mono', `${e.fromType}:${e.fromId} → ${e.toType}:${e.toId}`),
            );
            const actTd = mk('td');
            const delBtn = mk('button', 'btn danger small', 'Delete');
            delBtn.type = 'button';
            delBtn.addEventListener('click', async () => {
              try {
                await api('/api/v1/ontology/links', {
                  method: 'DELETE',
                  body: JSON.stringify({
                    linkName: e.linkName,
                    fromType: e.fromType,
                    fromId: e.fromId,
                    toType: e.toType,
                    toId: e.toId,
                  }),
                });
                showBanner(`Deleted link ${e.linkName}`, 'ok');
                state.bfsResult = await api('/api/v1/ontology/traverse', {
                  method: 'POST',
                  body: JSON.stringify({ startType: ot.typeName, startId: pkVal, maxDepth: Number(depthSelect.value), maxNodes: 50 }),
                });
                renderExplorer();
              } catch (err2) {
                showBanner(err2.message, 'err');
              }
            });
            actTd.append(delBtn);
            tr.append(actTd);
            tb.append(tr);
          }
          tbl.append(tb);
          tblWrap.append(tbl);
          bfsBox.append(tblWrap);
        }
      }
      inspector.append(bfsBox);

      // Add link form
      const linkBox = mk('div', 'sheet');
      linkBox.append(mk('div', 'sheet-title', 'Add link'));
      const linkNameIn = mk('input');
      linkNameIn.placeholder = 'Link name (e.g. ships_via)';
      linkNameIn.value = state.lastLinkName;
      const toTypeIn = mk('input');
      toTypeIn.placeholder = 'Target type (e.g. Carrier)';
      const toIdIn = mk('input');
      toIdIn.placeholder = 'Target ID';
      const markIn = mk('input');
      markIn.value = defaultMarkingsJson();
      markIn.placeholder = 'Visibility markings JSON';
      const addLinkBtn = mk('button', 'btn small primary', 'Create link');
      addLinkBtn.type = 'button';
      addLinkBtn.addEventListener('click', async () => {
        try {
          clearBanner();
          const markings = parseJsonInput(markIn.value, {});
          state.lastLinkName = linkNameIn.value.trim();
          await api('/api/v1/ontology/links', {
            method: 'POST',
            body: JSON.stringify({
              linkName: state.lastLinkName,
              fromType: ot.typeName,
              fromId: pkVal,
              toType: toTypeIn.value.trim(),
              toId: toIdIn.value.trim(),
              visibilityMarkings: markings,
            }),
          });
          showBanner(`Created link ${state.lastLinkName}`, 'ok');
          state.bfsResult = await api('/api/v1/ontology/traverse', {
            method: 'POST',
            body: JSON.stringify({ startType: ot.typeName, startId: pkVal, maxDepth: 2, maxNodes: 50 }),
          });
          renderExplorer();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      const r1 = mkField('link-name', 'Link name', linkNameIn);
      const r2 = mk('div', 'inline-pair');
      const r2a = mkField('link-to-type', 'Target type', toTypeIn);
      const r2b = mkField('link-to-id', 'Target ID', toIdIn);
      r2.append(r2a, r2b);
      const r3 = mkField('link-markings', 'Visibility markings JSON', markIn);
      linkBox.append(r1, r2, r3, addLinkBtn);
      inspector.append(linkBox);
    }
  }

  split.append(tableSheet, inspector);
  panel.replaceChildren(filterSheet, split);
}

/* ================================================================
   2. ACTIONS (Schema-driven Governed Action Forms)
   ================================================================ */
function renderActions() {
  const panel = el('panel-actions');
  const actions = state.schema?.actionTypes || [];
  if (actions.length === 0) {
    panel.replaceChildren(mk('div', 'empty-note', 'No actions registered in this domain bundle.'));
    return;
  }
  if (!state.selectedAction || !findActionDef(state.selectedAction)) {
    state.selectedAction = actions[0].actionName;
  }
  const at = findActionDef(state.selectedAction);
  const grid = mk('div', 'actions-grid');

  // Action picker column
  const listSheet = mk('div', 'sheet');
  const listHead = mk('div', 'sheet-head');
  listHead.append(mk('div', 'sheet-title', 'Registered actions'));
  listSheet.append(listHead);
  const list = mk('div', 'action-list');
  for (const item of actions) {
    const card = mk('button', `action-card ${item.actionName === at.actionName ? 'active' : ''}`);
    card.type = 'button';
    card.append(mk('div', 'action-name', item.actionName));
    const pills = mk('div', 'btn-row');
    pills.append(
      mk('span', 'pill info', item.targetType),
      mk('span', `pill ${item.impact === 'high' ? 'danger' : 'warn'}`, `${item.impact} impact`),
    );
    card.append(pills, mk('div', 'muted', item.adapterTier));
    card.addEventListener('click', () => {
      state.selectedAction = item.actionName;
      state.actionResult = null;
      renderActions();
    });
    list.append(card);
  }
  listSheet.append(list);

  // Form column
  const formSheet = mk('div', 'sheet');
  const head = mk('div', 'sheet-head');
  head.append(mk('div', 'sheet-title', at.actionName), mk('span', 'pill info', at.adapterTier));
  formSheet.append(head);
  formSheet.append(mk('div', 'meta-row', `Target: ${at.targetType} (${at.targetParam}) · Required roles: ${(at.requiredRoles || []).join(', ')}`));

  const paramInputs = new Map();
  for (const p of at.params || []) {
    const row = mk('div', 'field-row');
    const lbl = mk('label', '', `${p.name}${p.required ? ' *' : ''} (${p.type})`);
    let input;
    if (p.enumValues && p.enumValues.length > 0) {
      input = mk('select');
      for (const ev of p.enumValues) {
        const opt = mk('option', '', String(ev));
        opt.value = String(ev);
        input.append(opt);
      }
    } else if (p.type === 'boolean') {
      input = mk('select');
      for (const bv of ['false', 'true']) {
        const opt = mk('option', '', bv);
        opt.value = bv;
        input.append(opt);
      }
    } else {
      input = mk('input');
      input.type = p.type === 'number' || p.type === 'integer' ? 'number' : 'text';
      input.placeholder = `Enter ${p.name}`;
    }
    paramInputs.set(p.name, { def: p, input });
    formSheet.append(mkField(`action-param-${p.name}`, `${p.name}${p.required ? ' *' : ''} (${p.type})`, input));
  }

  const idemRow = mk('div', 'field-row');
  const idemLbl = mk('label', '', 'Idempotency key *');
  idemLbl.setAttribute('for', 'action-idem-key');
  const idemWrap = mk('div', 'toolbar');
  const idemInput = mk('input');
  idemInput.id = 'action-idem-key';
  idemInput.name = 'action-idem-key';
  idemInput.type = 'text';
  idemInput.value = randomKey(at.actionName);
  idemInput.className = 'mono';
  const genBtn = mk('button', 'btn small', 'New key');
  genBtn.type = 'button';
  genBtn.addEventListener('click', () => {
    idemInput.value = randomKey(at.actionName);
  });
  idemWrap.append(idemInput, genBtn);
  idemRow.append(idemLbl, idemWrap);
  formSheet.append(idemRow);

  const apprInput = mk('input');
  apprInput.type = 'text';
  apprInput.placeholder = 'Optional approved approvalId';
  formSheet.append(mkField('action-approval-id', 'Approval grant ID', apprInput));

  const envCheckWrap = mk('label', 'checkbox-row');
  const envCheck = mk('input');
  envCheck.id = 'action-tainted';
  envCheck.name = 'action-tainted';
  envCheck.type = 'checkbox';
  envCheckWrap.append(envCheck, document.createTextNode('Mark input as tainted / agent-originated'));
  formSheet.append(envCheckWrap);

  const runBtn = mk('button', 'btn primary', 'Execute action');
  runBtn.type = 'button';
  runBtn.addEventListener('click', async () => {
    const params = {};
    for (const [k, entry] of paramInputs.entries()) {
      const raw = entry.input.value;
      if (raw === '' && !entry.def.required) continue;
      if (entry.def.type === 'boolean') params[k] = raw === 'true';
      else if (entry.def.type === 'number' || entry.def.type === 'integer') params[k] = Number(raw);
      else params[k] = raw;
    }
    const payload = {
      idempotencyKey: idemInput.value.trim(),
      params,
      envelope: {
        touchedUntrustedFreeText: envCheck.checked,
        touchedExternalDocs: false,
        isAgentCaller: String(state.schema?.actor?.actorId || '').startsWith('agent:') || envCheck.checked,
        taintSources: envCheck.checked ? ['workspace_marked_untrusted'] : [],
      },
      ...(apprInput.value.trim() ? { approvalId: apprInput.value.trim() } : {}),
    };
    try {
      clearBanner();
      const value = await api(`/api/v1/actions/${encodeURIComponent(at.actionName)}/execute`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      state.actionResult = { ok: true, value };
      showBanner(`Action ${at.actionName} returned ${value.state}`, value.state === 'APPLIED' ? 'ok' : 'err');
      await refreshGovernance();
      renderActions();
    } catch (e) {
      state.actionResult = { ok: false, error: e.message };
      showBanner(e.message, 'err');
      renderActions();
    }
  });
  formSheet.append(runBtn);

  if (state.actionResult) {
    const resultSheet = mk('div', 'sheet');
    resultSheet.append(
      mk('div', 'sheet-title', state.actionResult.ok ? 'Execution result' : 'Action refused'),
      mk('pre', '', JSON.stringify(state.actionResult.ok ? state.actionResult.value : { error: state.actionResult.error }, null, 2)),
    );
    formSheet.append(resultSheet);
  }

  grid.append(listSheet, formSheet);
  panel.replaceChildren(grid);
}

/* ================================================================
   3. PIPELINES (Connectors, Datasets, SQL Pipelines, SVG Lineage DAG)
   ================================================================ */
function buildLineageDagSvg(lineage) {
  const wrap = mk('div', 'svg-viewport');
  const nodes = lineage?.nodes || [];
  const edges = lineage?.edges || [];
  if (nodes.length === 0) {
    wrap.append(mk('div', 'muted', 'No visible lineage edges yet. Ingest a dataset or create a pipeline to build the graph.'));
    return wrap;
  }

  const colOrder = { source: 0, dataset: 1, pipeline: 2 };
  const cols = [0, 1, 2, 3].map(() => []);
  const incomingFromPipeline = new Set(
    edges.filter((e) => e.upstreamKind === 'pipeline').map((e) => `${e.downstreamKind}:${e.downstreamId}`),
  );
  for (const n of nodes) {
    const key = `${n.kind}:${n.id}`;
    if (n.kind === 'dataset' && incomingFromPipeline.has(key)) cols[3].push(n);
    else cols[colOrder[n.kind] ?? 1].push(n);
  }
  const activeCols = cols.filter((c) => c.length > 0);
  const maxRows = Math.max(...activeCols.map((c) => c.length), 1);
  const nodeW = 166;
  const nodeH = 44;
  const colGap = 220;
  const rowGap = 64;
  const padX = 20;
  const padY = 20;
  const svgW = Math.max(activeCols.length * colGap - (colGap - nodeW) + padX * 2, 420);
  const svgH = Math.max(maxRows * rowGap - (rowGap - nodeH) + padY * 2, 120);

  const svg = mkSvg('svg', { width: svgW, height: svgH, viewBox: `0 0 ${svgW} ${svgH}`, class: 'svg-canvas' });
  const pos = new Map();
  activeCols.forEach((col, cIdx) => {
    const totalH = col.length * rowGap - (rowGap - nodeH);
    const startY = Math.round((svgH - totalH) / 2);
    col.forEach((n, rIdx) => {
      pos.set(`${n.kind}:${n.id}`, { x: padX + cIdx * colGap, y: startY + rIdx * rowGap });
    });
  });

  for (const e of edges) {
    const p1 = pos.get(`${e.upstreamKind}:${e.upstreamId}`);
    const p2 = pos.get(`${e.downstreamKind}:${e.downstreamId}`);
    if (!p1 || !p2) continue;
    const x1 = p1.x + nodeW;
    const y1 = p1.y + nodeH / 2;
    const x2 = p2.x;
    const y2 = p2.y + nodeH / 2;
    const mx = (x1 + x2) / 2;
    svg.append(mkSvg('path', { d: `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`, class: 'graph-edge' }));
    appendEdgeLabel(svg, mx, (y1 + y2) / 2, e.relation);
  }

  for (const n of nodes) {
    const p = pos.get(`${n.kind}:${n.id}`);
    if (!p) continue;
    const g = mkSvg('g', { class: `dag-node ${n.kind}` });
    g.append(mkSvg('rect', { x: p.x, y: p.y, width: nodeW, height: nodeH, rx: 6 }));
    const t1 = mkSvg('text', { x: p.x + 10, y: p.y + 17, class: 'node-text' });
    t1.textContent = n.kind;
    const t2 = mkSvg('text', { x: p.x + 10, y: p.y + 33, class: 'node-subtext' });
    t2.textContent = lineageDisplayName(n).slice(0, 22);
    g.append(t1, t2);
    svg.append(g);
  }

  wrap.append(svg);
  return wrap;
}

function renderPipelines() {
  const panel = el('panel-pipelines');
  if (!state.schema?.features?.pipelines) {
    panel.replaceChildren(mk('div', 'empty-note', 'Pipeline engine is disabled on this server.'));
    return;
  }

  // Top forms: Ingest + Create Pipeline
  const topGrid = mk('div', 'split-even');

  const ingestSheet = mk('div', 'sheet');
  const ingestHead = mk('div', 'sheet-head');
  ingestHead.append(mk('div', 'sheet-title', 'Ingest data'));
  const seg = mk('div', 'seg-tabs');
  for (const [mode, label] of [['csv', 'CSV'], ['rest', 'REST JSON'], ['postgres', 'Postgres']]) {
    const b = mk('button', `seg-btn ${state.ingestMode === mode ? 'active' : ''}`, label);
    b.type = 'button';
    b.addEventListener('click', () => {
      state.ingestMode = mode;
      renderPipelines();
    });
    seg.append(b);
  }
  ingestHead.append(seg);
  ingestSheet.append(ingestHead);

  const dsNameIn = mk('input');
  dsNameIn.placeholder = 'Dataset name (e.g. orders_q4)';
  const ingestBodyIn = state.ingestMode === 'csv' ? mk('textarea') : mk('input');
  if (state.ingestMode === 'csv') {
    ingestBodyIn.placeholder = 'order_id,status,amount\nO-1,pending,120';
    ingestBodyIn.className = 'mono';
  } else if (state.ingestMode === 'rest') {
    ingestBodyIn.type = 'url';
    ingestBodyIn.placeholder = 'https://allowlisted.example/items.json';
  } else {
    ingestBodyIn.type = 'text';
    ingestBodyIn.placeholder = 'public table name (e.g. orders; visra_* blocked)';
    ingestBodyIn.className = 'mono';
  }
  const ingestMarkIn = mk('input');
  ingestMarkIn.value = defaultMarkingsJson();
  const ingestBtnLabel =
    state.ingestMode === 'csv' ? 'Ingest CSV' : state.ingestMode === 'rest' ? 'Fetch REST JSON' : 'Snapshot Postgres table';
  const ingestBtn = mk('button', 'btn primary', ingestBtnLabel);
  ingestBtn.type = 'button';
  ingestBtn.addEventListener('click', async () => {
    try {
      clearBanner();
      const markings = parseJsonInput(ingestMarkIn.value, {});
      if (state.ingestMode === 'csv') {
        await api('/api/v1/connectors/csv', {
          method: 'POST',
          body: JSON.stringify({ datasetName: dsNameIn.value.trim(), csvText: ingestBodyIn.value, visibilityMarkings: markings }),
        });
      } else if (state.ingestMode === 'rest') {
        await api('/api/v1/connectors/rest', {
          method: 'POST',
          body: JSON.stringify({ datasetName: dsNameIn.value.trim(), url: ingestBodyIn.value.trim(), visibilityMarkings: markings }),
        });
      } else {
        await api('/api/v1/connectors/postgres', {
          method: 'POST',
          body: JSON.stringify({ datasetName: dsNameIn.value.trim(), sourceTable: ingestBodyIn.value.trim(), visibilityMarkings: markings }),
        });
      }
      showBanner(`Ingested dataset ${dsNameIn.value.trim()}`, 'ok');
      await refreshPipelinesData();
    } catch (e) {
      showBanner(e.message, 'err');
    }
  });
  const bodyLabel =
    state.ingestMode === 'csv' ? 'CSV content' : state.ingestMode === 'rest' ? 'Allowlisted REST URL' : 'Source Postgres table';
  const ir1 = mkField('ingest-ds-name', 'Dataset name', dsNameIn);
  const ir2 = mkField('ingest-body', bodyLabel, ingestBodyIn);
  const ir3 = mkField('ingest-markings', 'Visibility markings JSON', ingestMarkIn);
  ingestSheet.append(ir1, ir2, ir3, ingestBtn);

  // Create SQL pipeline form
  const pipSheet = mk('div', 'sheet');
  pipSheet.append(mk('div', 'sheet-title', 'Create SQL pipeline'));
  const pipNameIn = mk('input');
  pipNameIn.placeholder = 'Pipeline name (e.g. orders_by_status)';
  const pipInputsIn = mk('input');
  pipInputsIn.placeholder = 'Input dataset names (comma-separated)';
  const pipOutIn = mk('input');
  pipOutIn.placeholder = 'Output dataset name';
  const pipSqlIn = mk('textarea');
  pipSqlIn.className = 'mono';
  pipSqlIn.placeholder = 'SELECT status, COUNT(*) AS cnt FROM ds_orders_q4 GROUP BY status';
  const pipMarkIn = mk('input');
  pipMarkIn.value = defaultMarkingsJson();
  const createPipBtn = mk('button', 'btn primary', 'Save pipeline');
  createPipBtn.type = 'button';
  createPipBtn.addEventListener('click', async () => {
    try {
      clearBanner();
      const inputDatasets = pipInputsIn.value.split(',').map((s) => s.trim()).filter(Boolean);
      const visibilityMarkings = parseJsonInput(pipMarkIn.value, {});
      await api('/api/v1/pipelines', {
        method: 'POST',
        body: JSON.stringify({
          name: pipNameIn.value.trim(),
          inputDatasets,
          outputDatasetName: pipOutIn.value.trim(),
          selectSql: pipSqlIn.value,
          visibilityMarkings,
        }),
      });
      showBanner(`Saved pipeline ${pipNameIn.value.trim()}`, 'ok');
      await refreshPipelinesData();
    } catch (e) {
      showBanner(e.message, 'err');
    }
  });
  const pr1 = mk('div', 'inline-pair');
  const pr1a = mkField('pip-name', 'Pipeline name', pipNameIn);
  const pr1b = mkField('pip-output', 'Output dataset', pipOutIn);
  pr1.append(pr1a, pr1b);
  const pr2 = mkField('pip-inputs', 'Input datasets', pipInputsIn);
  const pr3 = mkField('pip-sql', 'Read-only SELECT SQL', pipSqlIn);
  const pr4 = mkField('pip-markings', 'Visibility markings JSON', pipMarkIn);
  pipSheet.append(pr1, pr2, pr3, pr4, createPipBtn);

  topGrid.append(ingestSheet, pipSheet);

  // Lineage DAG sheet
  const dagSheet = mk('div', 'sheet');
  const dagHead = mk('div', 'sheet-head');
  dagHead.append(mk('div', 'sheet-title', 'Lineage graph'));
  dagSheet.append(dagHead);
  dagSheet.append(buildLineageDagSvg(state.lineage));

  // Datasets sheet
  const dsSheet = mk('div', 'sheet');
  const dsHead = mk('div', 'sheet-head');
  dsHead.append(mk('div', 'sheet-title', 'Materialized datasets'));
  dsSheet.append(dsHead);
  if (state.datasets.length === 0) {
    dsSheet.append(mk('div', 'empty-note', 'No datasets visible to your token.'));
  } else {
    const wrap = mk('div', 'table-wrap');
    const tbl = mk('table');
    const thr = mk('tr');
    for (const h of ['Dataset', 'Table', 'Rows', 'Version', 'Columns', '']) thr.append(mk('th', '', h));
    const thead = mk('thead');
    thead.append(thr);
    const tbody = mk('tbody');
    for (const ds of state.datasets) {
      const tr = mk('tr');
      tr.append(
        mk('td', 'mono', ds.name),
        mk('td', 'mono', ds.backingTable),
        mk('td', '', ds.rowCount),
        mk('td', '', `v${ds.version}`),
        mk('td', 'mono', (ds.schema || []).join(', ')),
      );
      const td = mk('td');
      const prevBtn = mk('button', 'btn small', 'Preview');
      prevBtn.type = 'button';
      prevBtn.addEventListener('click', async () => {
        try {
          const preview = await api(`/api/v1/datasets/${encodeURIComponent(ds.name)}/rows?limit=25`);
          state.datasetPreview = { name: ds.name, ...preview };
          renderPipelines();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      td.append(prevBtn);
      tr.append(td);
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    wrap.append(tbl);
    dsSheet.append(wrap);
  }

  if (state.datasetPreview) {
    const pv = state.datasetPreview;
    const pvBox = mk('div', 'sheet');
    const pvHead = mk('div', 'sheet-head');
    pvHead.append(mk('div', 'sheet-title', `Preview: ${pv.name} (${pv.rows.length} of ${pv.totalRows} rows)`));
    const closeBtn = mk('button', 'btn small', 'Close');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => {
      state.datasetPreview = null;
      renderPipelines();
    });
    pvHead.append(closeBtn);
    pvBox.append(pvHead);
    const wrap = mk('div', 'table-wrap');
    const tbl = mk('table');
    const thead = mk('thead');
    const hr = mk('tr');
    for (const c of pv.schema || []) hr.append(mk('th', '', c));
    thead.append(hr);
    const tbody = mk('tbody');
    for (const r of pv.rows || []) {
      const tr = mk('tr');
      for (const c of pv.schema || []) tr.append(mk('td', 'mono', r[c] === null || r[c] === undefined ? '—' : String(r[c])));
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    wrap.append(tbl);
    pvBox.append(wrap);
    dsSheet.append(pvBox);
  }

  // Pipelines & Runs grid
  const bottomGrid = mk('div', 'split-even');
  const pListSheet = mk('div', 'sheet');
  const pListHead = mk('div', 'sheet-head');
  pListHead.append(mk('div', 'sheet-title', 'Saved pipelines'));
  pListSheet.append(pListHead);
  if (state.pipelines.length === 0) {
    pListSheet.append(mk('div', 'empty-note', 'No pipelines saved yet.'));
  } else {
    const wrap = mk('div', 'table-wrap');
    const tbl = mk('table');
    const thead = mk('thead');
    const hr = mk('tr');
    for (const h of ['Name', 'Output', 'Inputs', '']) hr.append(mk('th', '', h));
    thead.append(hr);
    const tbody = mk('tbody');
    for (const p of state.pipelines) {
      const tr = mk('tr');
      tr.append(
        mk('td', '', p.name),
        mk('td', 'mono', p.outputDatasetName),
        mk('td', 'mono', (p.inputDatasets || []).join(', ')),
      );
      const td = mk('td');
      const runBtn = mk('button', 'btn ok small', 'Run now');
      runBtn.type = 'button';
      runBtn.addEventListener('click', async () => {
        try {
          clearBanner();
          const run = await api(`/api/v1/pipelines/${encodeURIComponent(p.pipelineId)}/run`, { method: 'POST' });
          showBanner(`Pipeline ${p.name} finished: ${run.status} (${run.rowsWritten} rows)`, 'ok');
          await refreshPipelinesData();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      td.append(runBtn);
      tr.append(td);
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    wrap.append(tbl);
    pListSheet.append(wrap);
  }

  const runsSheet = mk('div', 'sheet');
  const runsHead = mk('div', 'sheet-head');
  runsHead.append(mk('div', 'sheet-title', 'Recent runs'));
  runsSheet.append(runsHead);
  if (state.runs.length === 0) {
    runsSheet.append(mk('div', 'empty-note', 'No pipeline runs recorded yet.'));
  } else {
    const wrap = mk('div', 'table-wrap');
    const tbl = mk('table');
    const thead = mk('thead');
    const hr = mk('tr');
    for (const h of ['Run ID', 'Status', 'Rows', 'Triggered by']) hr.append(mk('th', '', h));
    thead.append(hr);
    const tbody = mk('tbody');
    for (const r of state.runs) {
      const tr = mk('tr');
      tr.append(mk('td', 'mono', String(r.runId).slice(0, 14)));
      const stTd = mk('td');
      stTd.append(mk('span', `pill ${badgeClassForState(r.status)}`, r.status));
      tr.append(stTd, mk('td', '', r.rowsWritten), mk('td', '', r.triggeredBy));
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    wrap.append(tbl);
    runsSheet.append(wrap);
  }

  bottomGrid.append(pListSheet, runsSheet);
  panel.replaceChildren(topGrid, dagSheet, dsSheet, bottomGrid);
}

/* ================================================================
   4. ANALYTICS (Live Read-Only Aggregations + SVG Bar Chart)
   ================================================================ */
function buildBarChartSvg(buckets, total) {
  const wrap = mk('div', 'svg-viewport');
  if (!buckets || buckets.length === 0) {
    wrap.append(mk('div', 'muted', 'No rows matched for aggregation.'));
    return wrap;
  }
  const maxVal = Math.max(...buckets.map((b) => b.count), 1);
  const labelW = 180;
  const barMaxW = 380;
  const valW = 110;
  const rowH = 34;
  const svgW = labelW + barMaxW + valW + 24;
  const svgH = buckets.length * rowH + 16;
  const svg = mkSvg('svg', { width: svgW, height: svgH, viewBox: `0 0 ${svgW} ${svgH}`, class: 'svg-canvas' });

  buckets.forEach((b, idx) => {
    const y = 12 + idx * rowH;
    const width = Math.max(2, Math.round((b.count / maxVal) * barMaxW));
    const pct = total > 0 ? Math.round((b.count / total) * 100) : 0;

    const lbl = mkSvg('text', { x: 8, y: y + 16, class: 'bar-label' });
    lbl.textContent = String(b.bucket).slice(0, 24);
    svg.append(lbl);
    svg.append(mkSvg('rect', { x: labelW, y: y + 4, width: barMaxW, height: 18, rx: 4, class: 'bar-track' }));
    svg.append(mkSvg('rect', { x: labelW, y: y + 4, width, height: 18, rx: 4, class: 'bar-fill' }));
    const val = mkSvg('text', { x: labelW + barMaxW + 10, y: y + 16, class: 'bar-value' });
    val.textContent = `${b.count} (${pct}%)`;
    svg.append(val);
  });

  wrap.append(svg);
  return wrap;
}

function renderAnalytics() {
  const panel = el('panel-analytics');
  const objects = state.schema?.objectTypes || [];
  const datasets = state.datasets || [];
  const sources = state.analyticsMode === 'object'
    ? objects.map((o) => ({ name: o.typeName, cols: (o.fields || []).map((f) => f.name) }))
    : datasets.map((d) => ({ name: d.name, cols: d.schema || [] }));

  const ctrlSheet = mk('div', 'sheet');
  const toolbar = mk('div', 'toolbar');

  const seg = mk('div', 'seg-tabs');
  for (const mode of ['object', 'dataset']) {
    const btn = mk('button', `seg-btn ${state.analyticsMode === mode ? 'active' : ''}`, mode === 'object' ? 'Object types' : 'Datasets');
    btn.type = 'button';
    btn.addEventListener('click', () => {
      state.analyticsMode = mode;
      state.analyticsTarget = '';
      state.analyticsColumn = '';
      state.analyticsData = null;
      renderAnalytics();
    });
    seg.append(btn);
  }
  toolbar.append(seg);

  if (sources.length === 0) {
    ctrlSheet.append(toolbar, mk('div', 'empty-note', state.analyticsMode === 'object' ? 'No object types registered.' : 'No datasets visible to your token.'));
    panel.replaceChildren(ctrlSheet);
    return;
  }

  if (!state.analyticsTarget || !sources.some((s) => s.name === state.analyticsTarget)) {
    state.analyticsTarget = sources[0].name;
  }
  const activeSrc = sources.find((s) => s.name === state.analyticsTarget);
  if (!state.analyticsColumn || !activeSrc.cols.includes(state.analyticsColumn)) {
    state.analyticsColumn = activeSrc.cols[0] || '';
  }

  const targetSel = mk('select');
  targetSel.id = 'analytics-target';
  targetSel.name = 'analytics-target';
  targetSel.setAttribute('aria-label', 'Analytics target');
  for (const s of sources) {
    const opt = mk('option', '', s.name);
    opt.value = s.name;
    if (s.name === state.analyticsTarget) opt.selected = true;
    targetSel.append(opt);
  }
  targetSel.addEventListener('change', () => {
    state.analyticsTarget = targetSel.value;
    state.analyticsColumn = '';
    state.analyticsData = null;
    renderAnalytics();
  });

  const colSel = mk('select');
  colSel.id = 'analytics-column';
  colSel.name = 'analytics-column';
  colSel.setAttribute('aria-label', 'Group by column');
  for (const c of activeSrc.cols) {
    const opt = mk('option', '', c);
    opt.value = c;
    if (c === state.analyticsColumn) opt.selected = true;
    colSel.append(opt);
  }
  colSel.addEventListener('change', () => {
    state.analyticsColumn = colSel.value;
  });

  const runBtn = mk('button', 'btn primary', 'Run aggregation');
  runBtn.type = 'button';
  runBtn.addEventListener('click', async () => {
    try {
      clearBanner();
      if (state.analyticsMode === 'object') {
        const res = await api(`/api/v1/objects/${encodeURIComponent(state.analyticsTarget)}/aggregate`, {
          method: 'POST',
          body: JSON.stringify({ groupBy: state.analyticsColumn, maxBuckets: 25 }),
        });
        state.analyticsData = { total: res.totalVisibleCount, column: res.groupBy, buckets: res.buckets };
      } else {
        const res = await api(`/api/v1/datasets/${encodeURIComponent(state.analyticsTarget)}/aggregate`, {
          method: 'POST',
          body: JSON.stringify({ groupBy: state.analyticsColumn, maxBuckets: 25 }),
        });
        state.analyticsData = { total: res.totalRows, column: res.column, buckets: res.buckets };
      }
      renderAnalytics();
    } catch (e) {
      showBanner(e.message, 'err');
    }
  });

  toolbar.append(targetSel, mk('span', 'muted', 'Group by'), colSel, runBtn);
  ctrlSheet.append(toolbar);

  if (state.schema?.features?.views) {
    const viewBar = mk('div', 'saved-bar');
    const saveName = mk('input');
    saveName.id = 'analytics-view-name';
    saveName.name = 'analytics-view-name';
    saveName.type = 'text';
    saveName.placeholder = 'Save chart config as view...';
    saveName.setAttribute('aria-label', 'Analytics saved view name');
    const saveBtn = mk('button', 'btn small', 'Save view');
    saveBtn.type = 'button';
    saveBtn.addEventListener('click', async () => {
      const name = saveName.value.trim();
      if (!name) {
        showBanner('Enter a name for this saved analytics view first.', 'err');
        return;
      }
      try {
        await api('/api/v1/views', {
          method: 'POST',
          body: JSON.stringify({
            name,
            kind: 'analytics',
            config: {
              mode: state.analyticsMode,
              target: state.analyticsTarget,
              column: state.analyticsColumn,
            },
            visibilityMarkings: parseJsonInput(defaultMarkingsJson(), {}),
          }),
        });
        showBanner(`Saved Analytics view "${name}"`, 'ok');
        await refreshSavedViews();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });
    const chips = mk('div', 'chip-list');
    for (const v of state.savedViews.filter((sv) => sv.kind === 'analytics')) {
      const chip = mk('div', 'view-chip');
      const loadBtn = mk('button', 'chip-load', v.name);
      loadBtn.type = 'button';
      loadBtn.addEventListener('click', async () => {
        const cfg = v.config || {};
        state.analyticsMode = cfg.mode === 'dataset' ? 'dataset' : 'object';
        state.analyticsTarget = String(cfg.target || '');
        state.analyticsColumn = String(cfg.column || '');
        try {
          if (state.analyticsMode === 'object') {
            const res = await api(`/api/v1/objects/${encodeURIComponent(state.analyticsTarget)}/aggregate`, {
              method: 'POST',
              body: JSON.stringify({ groupBy: state.analyticsColumn, maxBuckets: 25 }),
            });
            state.analyticsData = { total: res.totalVisibleCount, column: res.groupBy, buckets: res.buckets };
          } else {
            const res = await api(`/api/v1/datasets/${encodeURIComponent(state.analyticsTarget)}/aggregate`, {
              method: 'POST',
              body: JSON.stringify({ groupBy: state.analyticsColumn, maxBuckets: 25 }),
            });
            state.analyticsData = { total: res.totalRows, column: res.column, buckets: res.buckets };
          }
          showBanner(`Loaded view "${v.name}"`, 'ok');
          renderAnalytics();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      const delBtn = mk('button', 'chip-del', '×');
      delBtn.type = 'button';
      delBtn.setAttribute('aria-label', `Delete saved view ${v.name}`);
      delBtn.addEventListener('click', async () => {
        try {
          await api(`/api/v1/views/${encodeURIComponent(v.viewId)}`, { method: 'DELETE' });
          await refreshSavedViews();
        } catch (e) {
          showBanner(e.message, 'err');
        }
      });
      chip.append(loadBtn, delBtn);
      chips.append(chip);
    }
    viewBar.append(saveName, saveBtn, chips);
    ctrlSheet.append(viewBar);
  }

  const nodes = [ctrlSheet];
  if (state.analyticsData) {
    const d = state.analyticsData;
    const top = d.buckets[0];
    const kpiGrid = mk('div', 'kpi-grid');
    for (const [label, value] of [
      ['Visible rows', String(d.total)],
      ['Groups returned', String(d.buckets.length)],
      ['Largest group', top ? `${top.bucket} (${top.count})` : '—'],
    ]) {
      const cell = mk('div', 'kpi-cell');
      cell.append(mk('div', 'kpi-label', label), mk('div', 'kpi-value', value));
      kpiGrid.append(cell);
    }
    const chartSheet = mk('div', 'sheet');
    const chartHead = mk('div', 'sheet-head');
    chartHead.append(mk('div', 'sheet-title', `Row count by ${d.column}`));
    chartSheet.append(chartHead);
    chartSheet.append(buildBarChartSvg(d.buckets, d.total));
    chartSheet.append(
      mk('div', 'note-box', 'Counts are scoped strictly to rows visible to your Bearer token via the read-only database role. Differential privacy is not applied to small buckets.'),
    );
    nodes.push(kpiGrid, chartSheet);
  }

  panel.replaceChildren(...nodes);
}

/* ================================================================
   5. ASSISTANT (AIP — Bounded Ontology Agent + Approval Queue)
   ================================================================ */
function renderAssistant() {
  const panel = el('panel-assistant');
  const aipEnabled = Boolean(state.schema?.features?.aip);
  const aipInfo = state.schema?.aip;

  const composerSheet = mk('div', 'sheet stack');
  const head = mk('div', 'sheet-head');
  head.append(
    mk('div', 'sheet-title', 'Ask Visra AIP'),
    aipEnabled && aipInfo
      ? mk('span', 'pill ok', `${aipInfo.provider} / ${aipInfo.model}`)
      : mk('span', 'pill warn', 'Not configured'),
  );
  composerSheet.append(head);

  if (!aipEnabled) {
    composerSheet.append(
      mk(
        'div',
        'note-box',
        'Set VISRA_AIP_PROVIDER (gemini, openai, anthropic, or ollama) and VISRA_AIP_API_KEY (remote providers) to enable live investigations. Every proposal still routes through Approvals with exact planHash verification.',
      ),
    );
    panel.replaceChildren(composerSheet);
    return;
  }

  const promptIn = mk('textarea');
  promptIn.placeholder = 'Example: Summarize pending orders and propose canceling O-EU-2 for stockout.';
  const submitBtn = mk('button', 'btn primary', state.aipPending ? 'Investigating...' : 'Run investigation');
  submitBtn.type = 'button';
  submitBtn.disabled = state.aipPending;
  submitBtn.addEventListener('click', async () => {
    const prompt = promptIn.value.trim();
    if (!prompt) {
      showBanner('Enter a question or investigation prompt first.', 'err');
      return;
    }
    state.aipPending = true;
    clearBanner();
    renderAssistant();
    try {
      const run = await api('/api/v1/aip/ask', {
        method: 'POST',
        body: JSON.stringify({ prompt }),
      });
      state.aipActiveRun = run;
      showBanner(`Investigation completed (${run.steps.length} tool call(s), ${run.proposals.length} proposal(s))`, 'ok');
      await Promise.all([refreshAipRuns(), refreshGovernance()]);
    } catch (e) {
      showBanner(e.message, 'err');
    } finally {
      state.aipPending = false;
      renderAssistant();
    }
  });

  composerSheet.append(
    mkField('aip-prompt', 'Investigation prompt', promptIn),
    mk('div', 'note-box', 'Read tools run strictly under your Bearer token markings. The assistant cannot execute external writes directly; proposed actions always enter Approvals as PENDING.'),
  );
  const actionsRow = mk('div', 'btn-row');
  actionsRow.append(submitBtn);
  composerSheet.append(actionsRow);

  const nodes = [composerSheet];

  if (state.aipActiveRun) {
    const run = state.aipActiveRun;
    const answerSheet = mk('div', 'sheet stack');
    const aHead = mk('div', 'sheet-head');
    aHead.append(
      mk('div', 'sheet-title', 'Answer'),
      mk('span', 'pill info', `${run.provider} / ${run.model}`),
    );
    answerSheet.append(aHead, mk('div', '', run.answer));

    if (run.proposals && run.proposals.length > 0) {
      const propWrap = mk('div', 'stack-sm');
      propWrap.append(mk('div', 'sheet-title', 'Queued action proposals'));
      for (const p of run.proposals) {
        const card = mk('div', 'sheet');
        const pHead = mk('div', 'sheet-head');
        pHead.append(
          mk('div', 'sheet-title', `${p.actionName} (${p.entityType}:${p.entityId})`),
          mk('span', 'pill warn', p.status),
        );
        const meta = mk('div', 'meta-row');
        meta.append(mk('span', 'mono', p.approvalId), mk('span', 'mono', `planHash: ${String(p.planHash).slice(0, 16)}...`));
        const goBtn = mk('button', 'btn small primary', 'Review in Approvals');
        goBtn.type = 'button';
        goBtn.addEventListener('click', () => switchTab('approvals', { keepBanner: true }));
        card.append(pHead, meta, mk('pre', '', JSON.stringify(p.proposedDiff, null, 2)), goBtn);
        propWrap.append(card);
      }
      answerSheet.append(propWrap);
    }

    if (run.steps && run.steps.length > 0) {
      const tHead = mk('div', 'sheet-title', 'Tool trace');
      const wrap = mk('div', 'table-wrap');
      const tbl = mk('table');
      const thead = mk('thead');
      const hr = mk('tr');
      for (const h of ['Step', 'Tool', 'Status', 'Summary']) hr.append(mk('th', '', h));
      thead.append(hr);
      const tbody = mk('tbody');
      for (const s of run.steps) {
        const tr = mk('tr');
        tr.append(mk('td', '', s.step), mk('td', 'mono', s.tool));
        const stTd = mk('td');
        stTd.append(mk('span', `pill ${s.ok ? 'ok' : 'danger'}`, s.ok ? 'OK' : 'Refused'));
        tr.append(stTd, mk('td', '', s.summary));
        tbody.append(tr);
      }
      tbl.append(thead, tbody);
      wrap.append(tbl);
      answerSheet.append(tHead, wrap);
    }

    nodes.push(answerSheet);
  }

  const histSheet = mk('div', 'sheet');
  const hHead = mk('div', 'sheet-head');
  hHead.append(mk('div', 'sheet-title', 'Recent investigations'));
  histSheet.append(hHead);
  if (state.aipRuns.length === 0) {
    histSheet.append(mk('div', 'empty-note', 'No investigations recorded yet.'));
  } else {
    const wrap = mk('div', 'table-wrap');
    const tbl = mk('table');
    const thead = mk('thead');
    const hr = mk('tr');
    for (const h of ['Time', 'Prompt', 'Tools', 'Proposals']) hr.append(mk('th', '', h));
    thead.append(hr);
    const tbody = mk('tbody');
    for (const r of state.aipRuns) {
      const tr = mk('tr', 'clickable');
      if (state.aipActiveRun && state.aipActiveRun.runId === r.runId) tr.classList.add('selected');
      tr.append(
        mk('td', 'mono', String(r.createdAtIso).slice(0, 19)),
        mk('td', '', String(r.prompt).slice(0, 72)),
        mk('td', '', (r.steps || []).length),
        mk('td', '', (r.proposals || []).length),
      );
      tr.addEventListener('click', () => {
        state.aipActiveRun = r;
        renderAssistant();
      });
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    wrap.append(tbl);
    histSheet.append(wrap);
  }
  nodes.push(histSheet);

  panel.replaceChildren(...nodes);
}

/* ================================================================
   6. GOVERNANCE (Approvals, Frozen Queue, Staging, Audit Log)
   ================================================================ */
function renderApprovals() {
  const panel = el('panel-approvals');
  const items = state.approvals;
  el('badge-approvals').textContent = String(items.length);
  if (items.length === 0) {
    panel.replaceChildren(mk('div', 'empty-note', 'No pending approval requests visible to your token.'));
    return;
  }
  const nodes = items.map((item) => {
    const card = mk('div', 'sheet');
    const head = mk('div', 'sheet-head');
    head.append(mk('div', 'sheet-title', `${item.actionName} (${item.entityType}:${item.entityId})`), mk('span', 'pill warn', item.status));
    const meta = mk('div', 'meta-row');
    meta.append(
      mk('span', 'mono', item.approvalId),
      mk('span', '', `Requested by ${item.requestedBy}`),
      mk('span', '', `Expires ${item.expiresAtIso}`),
    );
    const taint = mk('div', 'muted', `Taint reasons: ${(item.taintReasons || []).join(', ') || 'none'}`);
    const pre = mk('pre', '', JSON.stringify({ planHash: item.planHash, diff: item.proposedDiff }, null, 2));
    const controls = mk('div', 'controls');
    const note = mk('input');
    note.id = `approval-note-${item.approvalId}`;
    note.name = note.id;
    note.setAttribute('aria-label', 'Review note');
    note.placeholder = 'Optional review note';
    const approveBtn = mk('button', 'btn ok', 'Approve plan hash');
    approveBtn.type = 'button';
    approveBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/approvals/${encodeURIComponent(item.approvalId)}/decide`, {
          method: 'POST',
          body: JSON.stringify({ decision: 'APPROVED', decisionNote: note.value }),
        });
        showBanner(`Approved ${item.approvalId}`, 'ok');
        await refreshGovernance();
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
        await refreshGovernance();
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

function renderReconcile() {
  const panel = el('panel-reconcile');
  const items = state.reconcile;
  el('badge-reconcile').textContent = String(items.length);
  if (items.length === 0) {
    panel.replaceChildren(mk('div', 'empty-note', 'No frozen UNKNOWN_OUTCOME or DRIFT_CONFLICT actions visible.'));
    return;
  }
  const nodes = items.map((item) => {
    const card = mk('div', 'sheet');
    const head = mk('div', 'sheet-head');
    head.append(mk('div', 'sheet-title', `${item.actionType} (${item.entityType}:${item.entityId})`), mk('span', 'pill danger', item.state));
    const meta = mk('div', 'meta-row');
    meta.append(
      mk('span', 'mono', item.actionId),
      mk('span', '', `Tier: ${item.adapterTier}`),
      mk('span', 'mono', `Correlation: ${item.correlationId || 'none'}`),
    );
    if (item.lastErrorCode || item.lastErrorDetail) {
      card.append(mk('pre', '', `${item.lastErrorCode || ''}: ${item.lastErrorDetail || ''}`));
    }
    const controls = mk('div', 'controls');
    const select = mk('select');
    select.id = `reconcile-res-${item.actionId}`;
    select.name = select.id;
    select.setAttribute('aria-label', 'Resolution');
    for (const v of ['APPLIED', 'ROLLED_BACK', 'DRIFT_CONFLICT']) {
      const opt = mk('option', '', v);
      opt.value = v;
      select.append(opt);
    }
    const evidence = mk('input');
    evidence.id = `reconcile-ev-${item.actionId}`;
    evidence.name = evidence.id;
    evidence.setAttribute('aria-label', 'Evidence reference');
    evidence.placeholder = 'Mandatory evidence reference (receipt or ticket URL)';
    const resolveBtn = mk('button', 'btn primary', 'Resolve and unlock');
    resolveBtn.type = 'button';
    resolveBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/reconcile-queue/${encodeURIComponent(item.actionId)}/resolve`, {
          method: 'POST',
          body: JSON.stringify({ resolution: select.value, evidenceRef: evidence.value }),
        });
        showBanner(`Resolved ${item.actionId} as ${select.value}`, 'ok');
        await refreshGovernance();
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

function renderStaging() {
  const panel = el('panel-staging');
  const items = state.staging;
  el('badge-staging').textContent = String(items.length);
  if (items.length === 0) {
    panel.replaceChildren(mk('div', 'empty-note', 'No unpromoted Zone 1 drafts visible.'));
    return;
  }
  const nodes = items.map((item) => {
    const card = mk('div', 'sheet');
    const head = mk('div', 'sheet-head');
    head.append(mk('div', 'sheet-title', item.stagingId), mk('span', 'pill warn', item.candidateType));
    const meta = mk('div', 'meta-row');
    meta.append(mk('span', '', `Source: ${item.sourceUri}`), mk('span', '', `Quote: "${item.provenanceQuote}"`));
    const pre = mk('pre', '', JSON.stringify(item.payload, null, 2));
    const controls = mk('div', 'controls');
    const typeIn = mk('input');
    typeIn.id = `staging-type-${item.stagingId}`;
    typeIn.name = typeIn.id;
    typeIn.setAttribute('aria-label', 'Candidate or target type');
    typeIn.value = item.candidateType;
    typeIn.placeholder = 'Renamed or target type';
    const retypeBtn = mk('button', 'btn', 'Rename type');
    retypeBtn.type = 'button';
    retypeBtn.addEventListener('click', async () => {
      try {
        await api(`/api/v1/staging/${encodeURIComponent(item.stagingId)}/retype`, {
          method: 'PATCH',
          body: JSON.stringify({ newCandidateType: typeIn.value }),
        });
        showBanner(`Renamed ${item.stagingId}`, 'ok');
        await refreshGovernance();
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
          body: JSON.stringify({ targetType: typeIn.value, isAgentCaller: false }),
        });
        showBanner(`Promoted ${item.stagingId}`, 'ok');
        await refreshGovernance();
      } catch (e) {
        showBanner(e.message, 'err');
      }
    });
    controls.append(typeIn, retypeBtn, promoteBtn);
    card.append(head, meta, pre, controls);
    return card;
  });
  panel.replaceChildren(...nodes);
}

function renderAudit() {
  const panel = el('panel-audit');
  const items = state.audit;
  if (items.length === 0) {
    panel.replaceChildren(mk('div', 'empty-note', 'No audit entries visible to your token.'));
    return;
  }
  const sheet = mk('div', 'sheet');
  const wrap = mk('div', 'table-wrap');
  const tbl = mk('table');
  const thead = mk('thead');
  const hr = mk('tr');
  for (const h of ['Time', 'Event', 'Action', 'Entity', 'Actor', 'Outcome']) hr.append(mk('th', '', h));
  thead.append(hr);
  const tbody = mk('tbody');
  for (const entry of items) {
    const tr = mk('tr');
    tr.append(
      mk('td', 'mono', entry.recordedAtIso),
      mk('td', '', entry.eventType),
      mk('td', 'mono', entry.actionType),
      mk('td', 'mono', `${entry.entityType || '-'}:${entry.entityId || '-'}`),
      mk('td', '', entry.actorId),
    );
    const outTd = mk('td');
    outTd.append(mk('span', `pill ${badgeClassForState(entry.outcomeState)}`, entry.outcomeState));
    tr.append(outTd);
    tbody.append(tr);
  }
  tbl.append(thead, tbody);
  wrap.append(tbl);
  sheet.append(wrap);
  panel.replaceChildren(sheet);
}

/* ================================================================
   DATA LOADING & NAVIGATION
   ================================================================ */
async function refreshGovernance() {
  const [approvals, reconcile, staging, audit] = await Promise.all([
    api('/api/v1/approvals').catch(() => []),
    api('/api/v1/reconcile-queue'),
    api('/api/v1/staging'),
    api('/api/v1/audit'),
  ]);
  state.approvals = approvals || [];
  state.reconcile = reconcile || [];
  state.staging = staging || [];
  state.audit = audit || [];
  renderApprovals();
  renderReconcile();
  renderStaging();
  renderAudit();
}

async function refreshPipelinesData() {
  if (!state.schema?.features?.pipelines) return;
  const [datasets, pipelines, runs, lineage] = await Promise.all([
    api('/api/v1/datasets'),
    api('/api/v1/pipelines'),
    api('/api/v1/pipeline-runs'),
    api('/api/v1/lineage'),
  ]);
  state.datasets = datasets || [];
  state.pipelines = pipelines || [];
  state.runs = runs || [];
  state.lineage = lineage || { nodes: [], edges: [] };
  renderPipelines();
  renderAnalytics();
}

async function refreshSavedViews() {
  if (!state.schema?.features?.views) {
    state.savedViews = [];
    return;
  }
  const views = await api('/api/v1/views').catch(() => []);
  state.savedViews = views || [];
  renderExplorer();
  renderAnalytics();
}

async function refreshAipRuns() {
  if (!state.schema?.features?.aip) {
    state.aipRuns = [];
    renderAssistant();
    return;
  }
  const runs = await api('/api/v1/aip/runs').catch(() => []);
  state.aipRuns = runs || [];
  renderAssistant();
}

async function refreshAll() {
  if (!state.token) return;
  try {
    state.schema = await api('/api/v1/schema');
    const actor = state.schema.actor;
    const pill = el('actor-pill');
    pill.textContent = `${actor.actorId} (${(actor.roles || []).join(', ')})`;
    pill.classList.remove('hidden');

    if (!state.selectedType && state.schema.objectTypes.length > 0) {
      state.selectedType = state.schema.objectTypes[0].typeName;
    }
    await Promise.all([
      state.selectedType ? runObjectSearch() : Promise.resolve(),
      refreshGovernance(),
      refreshPipelinesData(),
      refreshAipRuns(),
      refreshSavedViews(),
    ]);
    renderActions();
    renderAnalytics();
    renderAssistant();
  } catch (e) {
    showBanner(e.message, 'err');
  }
}

function switchTab(tab, opts = {}) {
  state.activeTab = tab;
  const meta = VIEW_META[tab] || VIEW_META.explorer;
  el('view-title').textContent = meta.title;
  el('view-subtitle').textContent = meta.subtitle;
  if (!opts.keepBanner) clearBanner();
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  for (const name of Object.keys(VIEW_META)) {
    el(`panel-${name}`).classList.toggle('hidden', name !== tab);
  }
  window.scrollTo(0, 0);
}

document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

el('auth-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const value = el('token-input').value.trim();
  if (!value) {
    showBanner('Paste a signed Bearer token first.', 'err');
    return;
  }
  state.token = value;
  clearBanner();
  el('auth-empty').classList.add('hidden');
  el('workspace').classList.remove('hidden');
  el('disconnect-btn').classList.remove('hidden');
  el('token-input').value = '';
  switchTab(state.activeTab);
  await refreshAll();
});

el('disconnect-btn').addEventListener('click', () => {
  state.token = '';
  state.schema = null;
  state.searchRows = [];
  state.selectedRow = null;
  state.bfsResult = null;
  state.bfsCenter = null;
  state.savedViews = [];
  state.datasets = [];
  state.pipelines = [];
  state.runs = [];
  state.lineage = { nodes: [], edges: [] };
  state.analyticsData = null;
  state.aipRuns = [];
  state.aipActiveRun = null;
  state.aipPending = false;
  state.actionResult = null;
  el('actor-pill').classList.add('hidden');
  el('workspace').classList.add('hidden');
  el('auth-empty').classList.remove('hidden');
  el('disconnect-btn').classList.add('hidden');
  for (const name of Object.keys(VIEW_META)) {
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
