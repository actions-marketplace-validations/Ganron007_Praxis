/**
 * Findings (UI-01): master-detail triage workbench.
 * Sticky single-row filter bar (source / severity / evidence tier /
 * category / search / clear), scannable rows with tier badges, and a
 * right-hand slide-over detail drawer. All actions are delegated
 * [data-action] handlers — zero inline handlers (BUG-07).
 */
import { esc, truncPath, copyText, onAction, sevClass, tierClass } from '../dom.js';
import { state } from '../state.js';

const TIERS = ['proven', 'heuristic', 'advisory'];

function filteredFindings() {
  const report = state.selectedReport;
  if (!report) return [];
  const f = state.filters;
  return (report.findings || []).filter(x => {
    if (f.severity !== 'all' && x.severity !== f.severity) return false;
    if (f.tier !== 'all' && (x.evidenceTier || 'heuristic') !== f.tier) return false;
    if (f.category !== 'all' && x.category !== f.category) return false;
    if (f.source !== 'all' && x.source !== f.source) return false;
    if (f.control && !(x.standards && Object.values(x.standards).flat().includes(f.control))) return false;
    if (f.search) {
      const hay = `${x.rule || ''} ${x.title || ''} ${x.file || ''} ${x.description || ''}`.toLowerCase();
      if (!hay.includes(f.search.toLowerCase())) return false;
    }
    return true;
  });
}

function sevPill(sev) {
  const s = sevClass(sev);
  return `<span class="pill sev-${s}">${s.toUpperCase()}</span>`;
}

function tierPill(tier) {
  const t = tierClass(tier);
  return `<span class="pill tier-${t}">${t.toUpperCase()}</span>`;
}

function renderListInto(container) {
  const report = state.selectedReport;
  const findings = report.findings || [];
  const list = filteredFindings();
  if (!list.length) {
    container.innerHTML = `<div class="empty"><h3>No findings match</h3><p>Adjust the filters above — ${findings.length} finding(s) in this scan.</p></div>`;
    return;
  }
  // Group by source, preserving first-seen order.
  const groups = new Map();
  for (const f of list) {
    const src = f.source || 'Unknown';
    if (!groups.has(src)) groups.set(src, []);
    groups.get(src).push(f);
  }
  container.innerHTML = [...groups.entries()].map(([src, items]) => `
    <div class="small muted strong mt-3 mb-2">SOURCE: ${esc(src.toUpperCase())} (${items.length})</div>
    <div class="card card-flush">
      <table class="tbl findings-tbl">
        <thead><tr>
          <th class="col-sev">Severity</th>
          <th class="col-tier">Tier</th>
          <th class="col-rule">Rule &amp; Title</th>
          <th class="col-loc">Location</th>
          <th class="col-source">Source</th>
        </tr></thead>
        <tbody>
      ${items.map(f => {
        const idx = findings.indexOf(f);
        const loc = `${f.file || ''}:${f.line || ''}`;
        return `<tr data-action="open-finding" data-idx="${idx}" title="${esc(loc)}">
          <td class="col-sev">${sevPill(f.severity)}</td>
          <td class="col-tier">${tierPill(f.evidenceTier)}${f.aiAdvisory === 'likely_false_positive' ? ' <span class="pill badge-fp">ADVISORY FP</span>' : ''}</td>
          <td class="col-rule"><span class="mono rule-name">${esc(f.rule || '')}</span><span class="rule-title">${esc(f.title || '')}</span></td>
          <td class="col-loc mono loc-cell" title="${esc(loc)}">${esc(truncPath(loc))}</td>
          <td class="col-source"><span class="pill">${esc(f.source || 'Unknown')}</span></td>
        </tr>`;
      }).join('')}
        </tbody></table>
    </div>`).join('');
}

function openDrawer(idx) {
  const report = state.selectedReport;
  const f = (report?.findings || [])[Number(idx)];
  const drawer = document.getElementById('detail-drawer');
  if (!f || !drawer) return;
  state.selectedFindingIdx = Number(idx);
  const standards = f.standards && Object.keys(f.standards).length
    ? Object.entries(f.standards).map(([std, ids]) => `<div class="row-flex mb-2"><span class="flabel">${esc(std)}</span>${(ids || []).map(id => `<span class="pill">${esc(id)}</span>`).join('')}</div>`).join('')
    : '<span class="muted small">None mapped</span>';
  // Raw evidence text here; the single esc() at the <pre> insertion below
  // handles markup safety (per-line esc() here double-escaped entities —
  // screenshot catch: `&#39;` rendered literally in the drawer).
  const evidence = (f.codeContext && f.codeContext.length)
    ? f.codeContext.map(c => `${(c.highlight ? '▸ ' : '  ')}${c.text || ''}`).join('\n')
    : (f.matched || '');
  const tier = TIERS.includes(f.evidenceTier) ? f.evidenceTier : 'heuristic';
  drawer.innerHTML = `
    <div class="drawer-head">
      <h2 class="drawer-title">${esc(f.title || f.rule || 'Finding')}</h2>
      <button type="button" class="btn btn-sm btn-ghost" data-action="drawer-close" aria-label="Close details">✕</button>
    </div>
    <div class="row-flex mb-3">
      ${sevPill(f.severity)} ${tierPill(tier)}
      ${f.aiAdvisory === 'likely_false_positive' ? '<span class="pill badge-fp">ADVISORY FP</span>' : ''}
      <span class="pill mono">${esc(f.rule || '')}</span>
      <span class="pill">${esc(f.source || 'Unknown')}</span>
    </div>
    <div class="stack">
      <div><span class="flabel">Location</span><div class="mono">${esc(f.file || '')}:${esc(f.line || '')}</div></div>
      <div><span class="flabel">Evidence</span><pre class="codeblock">${esc(evidence)}</pre></div>
      <div><span class="flabel">Evidence tier</span><div>${tierPill(tier)}${f.verified === true ? ' <span class="pill badge-ok">VERIFIER CONFIRMED</span>' : ''}${f.verified === false ? ' <span class="pill badge-fail">VERIFIER DOWNGRADED</span>' : ''}</div>
      ${f.verifierNote ? `<div class="small muted mt-2">${esc(f.verifierNote)}</div>` : ''}</div>
      ${f.aiAdvisory === 'likely_false_positive' ? `<div><span class="flabel">AI advisory</span><div class="small">LLM judged this likely a false positive — retained by default (advisory-only). Pass <span class="mono">--apply-ai-fp</span> to suppress at scan time.</div></div>` : ''}
      <div><span class="flabel">Description</span><div>${esc(f.description || '')}</div></div>
      ${f.fix ? `<div><span class="flabel">Remediation</span><div>${esc(typeof f.fix === 'string' ? f.fix : f.fix.description || JSON.stringify(f.fix))}</div></div>` : ''}
      <div><span class="flabel">Standards</span><div class="mt-2">${standards}</div></div>
      <div class="drawer-actions">
        <button type="button" class="btn btn-sm" data-action="copy-path" data-file="${esc(f.file || '')}">Copy path</button>
        ${state.config?.enableFix ? `<button type="button" class="btn btn-sm btn-primary" data-action="fix-preview" data-file="${esc(f.file || '')}" data-line="${esc(f.line || '')}" data-rule="${esc(f.rule || '')}">Preview fix…</button>` : ''}
      </div>
    </div>`;
  drawer.hidden = false;
  const backdrop = document.getElementById('drawer-backdrop');
  if (backdrop) backdrop.hidden = false;
}

export function closeDrawer() {
  const drawer = document.getElementById('detail-drawer');
  if (drawer) drawer.hidden = true;
  const backdrop = document.getElementById('drawer-backdrop');
  if (backdrop) backdrop.hidden = true;
  state.selectedFindingIdx = -1;
}

onAction('open-finding', (ds) => openDrawer(ds.idx));
onAction('drawer-close', () => closeDrawer());
onAction('copy-path', (ds) => copyText(ds.file || '', 'Path'));

export async function mountFindings(root, ctx) {
  // Deep-link params (standards drill-down, portfolio drill-down) —
  // consumed once, then stripped from the hash so later re-renders
  // (filter clears) do not resurrect them.
  const p = ctx.params || new URLSearchParams();
  const dl = {
    control: p.get('control'),
    source: p.get('source'),
    tier: p.get('tier'),
    category: p.get('category'),
    projectId: p.get('projectId'),
    jobId: p.get('jobId'),
  };
  const hasFilters = Boolean(dl.control || dl.source || dl.tier || dl.category);
  const hasReportParam = Boolean(dl.projectId || dl.jobId);
  if (hasFilters || hasReportParam) {
    // A drill-down must land on exactly the requested slice: reset every
    // unrelated filter to its default before applying the requested ones
    // (stale severity/tier/search from a previous visit leaked through).
    state.filters = { severity: 'all', category: 'all', source: 'all', tier: 'all', search: '', control: '' };
    if (dl.control) state.filters.control = dl.control;
    if (dl.source) state.filters.source = dl.source;
    if (dl.tier) state.filters.tier = dl.tier;
    if (dl.category) state.filters.category = dl.category;
    try { history.replaceState(null, '', '#/findings'); } catch { /* noop */ }
  }
  if (hasReportParam) {
    const jobs = state.jobs || [];
    const byJob = dl.jobId ? jobs.find(j => j.id === dl.jobId) : null;
    const fallback = dl.projectId ? jobs.filter(j => j.projectId === dl.projectId && j.hasResult).pop() : null;
    const pid = dl.projectId || byJob?.projectId || fallback?.projectId || '';
    const jid = dl.jobId || fallback?.id || '';
    const current = state.selectedReport;
    const needsLoad = Boolean(jid) && (current?.projectId !== pid || current?.jobId !== jid);
    if (needsLoad && typeof ctx?.loadReport === 'function') {
      // Stay on a clean loading state while the clicked repo's report loads
      // (instead of flashing "No scan selected" before the fetch resolves).
      root.innerHTML = `<div class="view-head"><h1 class="view-title">Findings</h1></div>
        <div class="empty"><h3>Loading report…</h3><p>Fetching the selected scan report.</p></div>`;
      try {
        await ctx.loadReport(pid, jid, { switchToFindings: false });
      } catch (err) {
        root.innerHTML = `<div class="view-head"><h1 class="view-title">Findings</h1></div>
          <div class="empty"><h3>Report unavailable</h3><p>${esc(err?.message || 'Could not load the selected scan report.')}</p></div>`;
      }
      return;
    }
  }
  const report = state.selectedReport;
  if (!report) {
    root.innerHTML = `<div class="view-head"><h1 class="view-title">Findings</h1></div>
      <div class="empty"><img class="empty-logo" src="/assets/praxis-mark.svg" alt="Praxis" width="44" height="57"><h3>No scan selected</h3><p>Run a scan first — findings are computed per scan.</p>
      <button type="button" class="btn btn-primary" data-action="open-new-scan">New Scan</button></div>`;
    return;
  }
  const findings = report.findings || [];
  const sources = [...new Set(findings.map(f => f.source || 'Unknown'))];
  const categories = [...new Set(findings.map(f => f.category || 'unknown'))];
  const f = state.filters;
  const grade = typeof report.grade === 'object' ? report.grade?.letter : report.grade;
  root.innerHTML = `
    <div class="view-head">
      <h1 class="view-title">Findings</h1>
      <span class="view-sub">${esc(report.projectName || '')} — ${esc(report.score ?? '')}/100 (${esc(grade || '')}) · ${findings.length} finding(s)${report.scanComplete === false ? ' · PARTIAL SCAN' : ''}</span>
    </div>
    <div class="filter-bar" role="search">
      <select class="field" data-change="findings-source" aria-label="Source filter">
        <option value="all">All Sources (${findings.length})</option>
        ${sources.map(s => `<option value="${esc(s)}" ${f.source === s ? 'selected' : ''}>${esc(s)}</option>`).join('')}
      </select>
      <span class="row-flex" role="group" aria-label="Severity filter">
        <button type="button" class="chip ${f.severity === 'all' ? 'active' : ''}" data-action="sev-chip" data-sev="all">All</button>
        ${['critical', 'high', 'medium', 'low'].map(s => `<button type="button" class="chip ${f.severity === s ? 'active' : ''}" data-action="sev-chip" data-sev="${s}">${s[0].toUpperCase() + s.slice(1)} (${findings.filter(x => x.severity === s).length})</button>`).join('')}
      </span>
      <select class="field" data-change="findings-tier" aria-label="Evidence tier filter">
        <option value="all" ${f.tier === 'all' ? 'selected' : ''}>All Tiers</option>
        ${TIERS.map(t => `<option value="${t}" ${f.tier === t ? 'selected' : ''}>${t[0].toUpperCase() + t.slice(1)}</option>`).join('')}
      </select>
      <select class="field" data-change="findings-category" aria-label="Category filter">
        <option value="all">All Categories</option>
        ${categories.map(c => `<option value="${esc(c)}" ${f.category === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}
      </select>
      <input class="field grow" type="search" placeholder="Search rule, file, title…" value="${esc(f.search)}" data-input="findings-search" aria-label="Search findings">
      ${f.control ? `<span class="pill">Control: ${esc(f.control)} <button type="button" class="btn-inline" data-action="clear-control" aria-label="Clear control filter">✕</button></span>` : ''}
      <button type="button" class="btn btn-sm btn-ghost" data-action="clear-filters">Clear Filters</button>
    </div>
    <div id="findings-list"></div>`;
  renderListInto(root.querySelector('#findings-list'));
}

onAction('sev-chip', (ds, _el) => {
  state.filters.severity = ds.sev;
  document.querySelectorAll('[data-action="sev-chip"]').forEach(b => b.classList.toggle('active', b.dataset.sev === ds.sev));
  const box = document.getElementById('findings-list');
  if (box) renderListInto(box);
});
onAction('findings-source', (ds, el) => { state.filters.source = el.value; const b = document.getElementById('findings-list'); if (b) renderListInto(b); });
onAction('findings-tier', (ds, el) => { state.filters.tier = el.value; const b = document.getElementById('findings-list'); if (b) renderListInto(b); });
onAction('findings-category', (ds, el) => { state.filters.category = el.value; const b = document.getElementById('findings-list'); if (b) renderListInto(b); });
onAction('findings-search', (ds, el) => { state.filters.search = el.value; const b = document.getElementById('findings-list'); if (b) renderListInto(b); });
onAction('clear-filters', () => {
  state.filters = { severity: 'all', category: 'all', source: 'all', tier: 'all', search: '', control: '' };
  document.dispatchEvent(new CustomEvent('praxis:rerender'));
});
onAction('clear-control', () => {
  state.filters.control = '';
  document.dispatchEvent(new CustomEvent('praxis:rerender'));
});
