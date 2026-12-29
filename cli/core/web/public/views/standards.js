/**
 * Standards (UI-01): 3-state compliance workspace over the live registry
 * (bootstrap catalog preserves `detectable`). Statuses come from the
 * selected report's standardsSummary, merged with catalog metadata.
 * Zero findings mapped is never presented as a pass.
 *
 * Layout: header, framework tabs, KPIs and the filter bar mount once and
 * stay put; typing in the search box only re-renders `#standards-list`
 * in place (a full re-render used to replace the input and drop focus on
 * every keystroke).
 */
import { esc, onAction, sevClass } from '../dom.js';
import { state } from '../state.js';

function statusOf(report, stdName, control) {
  const summary = report?.standardsSummary?.[stdName];
  const entry = (summary?.controls || []).find(c => c.id === control.id);
  if (entry?.status) return entry.status;
  if (control.detectable === false) return 'not_statically_assessable';
  const evidence = (report?.findings || []).filter(f => f.standards?.[stdName]?.includes(control.id));
  return evidence.length ? 'flagged' : 'clear';
}

function badgeFor(status, count) {
  if (status === 'flagged') return `<span class="pill badge-flagged">${count || ''} FLAGGED</span>`;
  if (status === 'not_statically_assessable') return '<span class="pill badge-na">NOT STATICALLY ASSESSABLE</span>';
  return '<span class="pill badge-nofindings">NO FINDINGS MAPPED</span>';
}

function evidenceFor(report, stdName, controlId) {
  return (report?.findings || []).filter(f => f.standards?.[stdName]?.includes(controlId));
}

function currentStandard() {
  const catalog = state.bootstrap.standards || [];
  return catalog.find(s => s.name === state.standards.selected) || catalog[0] || null;
}

function selectControls(std, report) {
  return (std?.controls || []).map(c => ({
    ...c,
    _status: statusOf(report, std.name, c),
    _evidence: evidenceFor(report, std.name, c.id),
  }));
}

/** Render only the control cards into `#standards-list` (no filter-bar wipe). */
export function renderControlsInto(container) {
  if (!container) return;
  const report = state.selectedReport;
  const std = currentStandard();
  if (!std) {
    container.innerHTML = '<div class="empty"><h3>No standards catalog</h3><p>The standards registry failed to load.</p></div>';
    return;
  }
  const f = state.standards;
  const controls = selectControls(std, report);
  const visible = controls.filter(c => {
    if (f.status !== 'all' && c._status !== f.status) return false;
    if (f.source !== 'all' && !c._evidence.some(x => (x.source || 'Unknown') === f.source)) return false;
    if (f.search && !`${c.id} ${c.title}`.toLowerCase().includes(f.search.toLowerCase())) return false;
    return true;
  });
  container.innerHTML = visible.length ? visible.map(c => `
        <div class="card">
          <div class="control-head">
            <span class="mono strong control-id">${esc(c.id)}</span>
            <span class="control-title">${esc(c.title || '')}</span>
            <span class="control-badges">
              ${badgeFor(c._status, c._evidence.length)}
              ${c._status === 'not_statically_assessable' && c.reason ? `<span class="small muted" title="${esc(c.reason)}">ⓘ reason</span>` : ''}
            </span>
          </div>
          ${c.description ? `<div class="small muted mt-2">${esc(c.description)}</div>` : ''}
          ${c._evidence.length ? `
            <details class="control-evidence">
              <summary>Evidence (${c._evidence.length})</summary>
              ${[...new Set(c._evidence.map(x => x.source || 'Unknown'))].map(src => `
                <div class="evidence-group">
                  <div class="small muted strong">SOURCE: ${esc(src.toUpperCase())}</div>
                  ${c._evidence.filter(x => (x.source || 'Unknown') === src).map(x => {
                    const loc = `${x.file || ''}:${x.line || ''}`;
                    return `
                  <div class="evidence-row">
                    <span class="pill sev-${sevClass(x.severity)}">${sevClass(x.severity).toUpperCase()}</span>
                    <span class="evidence-title">${esc(x.title || x.rule || '')}</span>
                    <span class="mono muted evidence-path" title="${esc(loc)}">${esc(loc)}</span>
                    <button type="button" class="btn btn-sm btn-ghost evidence-action" data-action="std-view-findings" data-control="${esc(c.id)}" data-source="${esc(src)}">View in Findings</button>
                  </div>`;
                  }).join('')}
                </div>`).join('')}
            </details>` : ''}
        </div>`).join('') : '<div class="empty"><h3>No controls match</h3><p>Adjust the filters above.</p></div>';
}

export function mountStandards(root, _ctx) {
  const report = state.selectedReport;
  const catalog = state.bootstrap.standards || [];
  if (!catalog.length) {
    root.innerHTML = '<div class="empty"><h3>No standards catalog</h3><p>The standards registry failed to load.</p></div>';
    return;
  }
  if (!catalog.some(s => s.name === state.standards.selected)) state.standards.selected = catalog[0].name;
  const std = currentStandard();
  const f = state.standards;
  const controls = selectControls(std, report);
  const evidenceSources = [...new Set(controls.flatMap(c => c._evidence.map(x => x.source || 'Unknown')))];
  const flagged = controls.filter(c => c._status === 'flagged').length;
  const na = controls.filter(c => c._status === 'not_statically_assessable').length;
  const clear = controls.filter(c => c._status === 'clear').length;

  root.innerHTML = `
    <div class="view-head">
      <h1 class="view-title">Standards</h1>
      <span class="view-sub">3-state coverage — “No findings mapped” is not a pass. Tags are control references, not compliance certification.</span>
    </div>
    ${!report ? '<div class="empty mb-4"><img class="empty-logo" src="/assets/praxis-mark.svg" alt="Praxis" width="44" height="57"><h3>No scan selected</h3><p>Run a scan first — standards mapping is computed per scan.</p></div>' : ''}
    <div class="std-tabs" role="tablist" aria-label="Standards">
      ${catalog.map(s => `<button type="button" role="tab" aria-selected="${s.name === std.name ? 'true' : 'false'}" class="chip ${s.name === std.name ? 'active' : ''}" data-action="std-select" data-std="${esc(s.name)}">${esc(s.title || s.name)}</button>`).join('')}
    </div>
    <div class="kpi-row">
      <div class="kpi-card"><div class="kpi-value">${flagged}</div><div class="kpi-label">Flagged</div></div>
      <div class="kpi-card"><div class="kpi-value">${clear}</div><div class="kpi-label">No Findings Mapped</div></div>
      <div class="kpi-card"><div class="kpi-value">${na}</div><div class="kpi-label">Not Statically Assessable</div></div>
      <div class="kpi-card"><div class="kpi-value">${controls.length}</div><div class="kpi-label">Total Controls</div></div>
    </div>
    <div class="filter-bar">
      <select class="field" data-change="std-status" aria-label="Status filter">
        <option value="all" ${f.status === 'all' ? 'selected' : ''}>All statuses</option>
        <option value="flagged" ${f.status === 'flagged' ? 'selected' : ''}>Flagged</option>
        <option value="clear" ${f.status === 'clear' ? 'selected' : ''}>No Findings Mapped</option>
        <option value="not_statically_assessable" ${f.status === 'not_statically_assessable' ? 'selected' : ''}>Not Statically Assessable</option>
      </select>
      <select class="field" data-change="std-source" aria-label="Source filter">
        <option value="all">All Sources</option>
        ${evidenceSources.map(s => `<option value="${esc(s)}" ${f.source === s ? 'selected' : ''}>${esc(s)}</option>`).join('')}
      </select>
      <input class="field grow" type="search" placeholder="Search controls by ID or title…" value="${esc(f.search)}" data-input="std-search" aria-label="Search controls">
    </div>
    <div id="standards-list" class="stack"></div>`;
  renderControlsInto(root.querySelector('#standards-list'));
}

function refreshListInPlace() {
  const box = document.getElementById('standards-list');
  if (box) renderControlsInto(box);
}

onAction('std-select', (ds) => { state.standards.selected = ds.std; document.dispatchEvent(new CustomEvent('praxis:rerender')); });
onAction('std-status', (ds, el) => { state.standards.status = el.value; refreshListInPlace(); });
onAction('std-source', (ds, el) => { state.standards.source = el.value; refreshListInPlace(); });
onAction('std-search', (ds, el) => { state.standards.search = el.value; refreshListInPlace(); });
onAction('std-view-findings', (ds, el, ev) => {
  ev.preventDefault();
  // Reset ALL unrelated filters first — a drill-down must land on exactly
  // the clicked control/source slice, never on stale severity/tier/search.
  state.filters = { severity: 'all', category: 'all', source: 'all', tier: 'all', search: '', control: '' };
  state.filters.control = ds.control || '';
  state.filters.source = ds.source && ds.source !== 'Unknown' ? ds.source : 'all';
  location.hash = '#/findings';
});
