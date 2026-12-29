/**
 * Portfolio (UI-01): multi-repo posture — org KPIs, interactive
 * Projects × Categories heatmap (cells without a baseline job are
 * strictly non-interactive), stale/no-baseline badges, and project
 * add/remove/output-dir management.
 */
import { esc, onAction } from '../dom.js';
import { api } from '../api.js';
import { state } from '../state.js';

function intensity(n, max) {
  if (!n) return 0;
  const ratio = max > 0 ? n / max : 0;
  return ratio >= 0.66 ? 3 : ratio >= 0.33 ? 2 : 1;
}

export async function mountPortfolio(root) {
  let data = state.portfolio;
  if (!data) {
    root.innerHTML = '<div class="empty"><h3>Loading portfolio…</h3></div>';
    try {
      data = await api('GET', '/api/portfolio');
      state.portfolio = data;
    } catch (err) {
      root.innerHTML = `<div class="empty"><h3>Portfolio unavailable</h3><p>${esc(err.message)}</p></div>`;
      return;
    }
  }
  const totals = data.totals || {};
  const categories = data.heatmap?.categories || [];
  const cells = data.heatmap?.cells || {};
  const max = data.heatmap?.max || 0;
  const byId = new Map((data.projects || []).map(p => [p.id, p]));

  root.innerHTML = `
    <div class="view-head"><h1 class="view-title">Portfolio</h1><span class="view-sub">Multi-repo posture across registered projects</span></div>
    <div class="kpi-row">
      <div class="kpi-card"><div class="kpi-value">${totals.scanned ?? 0}/${totals.projects ?? 0}</div><div class="kpi-label">Projects With Baselines</div></div>
      <div class="kpi-card"><div class="kpi-value">${totals.avgScore ?? '—'}</div><div class="kpi-label">Avg Score</div></div>
      <div class="kpi-card"><div class="kpi-value">${totals.findings ?? 0}</div><div class="kpi-label">Total Findings</div></div>
      <div class="kpi-card"><div class="kpi-value">${totals.critical ?? 0}</div><div class="kpi-label">Critical</div></div>
    </div>
    <div class="card card-flush scroll-x mb-4">
      <table class="heatmap" aria-label="Findings by project and category">
        <thead><tr><th>Project</th>${categories.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead>
        <tbody>
        ${(data.projects || []).map(p => `
          <tr>
            <td class="strong">${esc(p.name)}${p.status === 'no-baseline' ? ' <span class="pill badge-skip">NO BASELINE</span>' : ''}${p.stale ? ' <span class="pill pill-warn">STALE &gt;7D</span>' : ''}</td>
            ${categories.map(cat => {
              const n = cells[p.id]?.[cat] || 0;
              const cls = `cell intensity-${intensity(n, max)}${p.stale ? ' is-stale' : ''}`;
              return p.jobId
                ? `<td class="${cls}"><button type="button" class="cell-btn" data-action="portfolio-drill" data-project-id="${esc(p.id)}" data-job-id="${esc(p.jobId)}" data-category="${esc(cat)}" title="${esc(p.name)} · ${esc(cat)}: ${n}">${n}</button></td>`
                : `<td class="${cls}" title="No baseline scan for ${esc(p.name)}">${n}</td>`;
            }).join('')}
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
    <div class="stack">
      ${(data.projects || []).map(p => `
        <div class="card project-card">
          <div class="project-meta">
            <span class="strong">${esc(p.name)}</span>
            <span class="muted small">${p.score !== null && p.score !== undefined ? `Score ${esc(p.score)} · ` : ''}${p.findings} finding(s)${p.lastScanAt ? ` · last scan ${esc(p.lastScanAt)}` : ' · no scans yet'}</span>
          </div>
          <div class="project-actions">
            ${p.jobId ? `<button type="button" class="btn btn-sm" data-action="portfolio-drill" data-project-id="${esc(p.id)}" data-job-id="${esc(p.jobId)}">View findings</button>` : ''}
            <button type="button" class="btn btn-sm btn-primary" data-action="scan-project" data-project-id="${esc(p.id)}">Scan</button>
            <button type="button" class="btn btn-sm btn-ghost" data-action="edit-output-dir" data-project-id="${esc(p.id)}">Output dir…</button>
            <button type="button" class="btn btn-sm btn-ghost" data-action="remove-project" data-project-id="${esc(p.id)}" data-name="${esc(p.name)}">Remove</button>
          </div>
        </div>`).join('') || '<div class="empty"><h3>No projects</h3><p>Register a codebase to build your portfolio.</p></div>'}
    </div>
    <div class="card mt-4">
      <div class="strong mb-2">Register a codebase</div>
      <div class="row-flex">
        <input class="field grow" id="portfolio-add-path" type="text" placeholder="Local dir or Git URL (e.g. C:\\Projects\\MyApp or https://github.com/org/repo.git)" aria-label="Project path or Git URL">
        <button type="button" class="btn btn-primary" data-action="register-project">Register</button>
      </div>
    </div>`;
  void byId;
}

onAction('portfolio-drill', (ds) => {
  location.hash = `#/findings?projectId=${encodeURIComponent(ds.projectId || '')}&jobId=${encodeURIComponent(ds.jobId || '')}${ds.category && ds.category !== 'undefined' ? `&category=${encodeURIComponent(ds.category)}` : ''}`;
});
