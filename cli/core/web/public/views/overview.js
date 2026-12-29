/**
 * Overview (UI-01): executive posture only — score/grade KPI cards,
 * severity + evidence-tier breakdown, top-5 risks, freshness. No full
 * findings table, standards matrix, ABOM, or roster here.
 */
import { esc, truncPath, sevClass, tierClass } from '../dom.js';
import { state, tierCountsOf } from '../state.js';

function sevCount(findings, sev) {
  return findings.filter(f => f.severity === sev).length;
}

function barSegments(el, parts) {
  if (!el) return;
  el.innerHTML = '';
  const total = parts.reduce((s, p) => s + p.n, 0) || 1;
  for (const p of parts) {
    if (!p.n) continue;
    const seg = document.createElement('div');
    seg.className = `prop-seg-${p.cls}`;
    seg.style.width = `${(p.n / total) * 100}%`;
    seg.title = `${p.label}: ${p.n}`;
    el.appendChild(seg);
  }
}

export function mountOverview(root, _ctx) {
  const report = state.selectedReport;
  if (!report) {
    root.innerHTML = `
      <div class="view-head"><h1 class="view-title">Overview</h1></div>
      <div class="empty">
        <img class="empty-logo" src="/assets/praxis-mark.svg" alt="Praxis" width="44" height="57">
        <h3>No scan selected</h3>
        <p>Register a project and run your first scan to see posture here.</p>
        <button type="button" class="btn btn-primary" data-action="open-new-scan">New Scan</button>
      </div>`;
    return;
  }
  const findings = report.findings || [];
  const tiers = tierCountsOf(report);
  const flagged = Object.values(report.standardsSummary || {}).reduce((s, v) => s + (v.flaggedControls || 0), 0);
  const grade = typeof report.grade === 'object' ? report.grade?.letter : report.grade;
  const topRisks = [...findings]
    .filter(f => f.severity === 'critical' || f.severity === 'high')
    .slice(0, 5);
  const job = (state.jobs || []).find(j => j.id === report.jobId);
  const partial = report.scanComplete === false;

  root.innerHTML = `
    <div class="view-head">
      <h1 class="view-title">Overview</h1>
      <span class="view-sub">${esc(report.projectName || '')} · Executive posture</span>
      ${partial ? '<span class="pill pill-warn">Partial scan</span>' : ''}
    </div>
    <div class="kpi-row">
      <div class="kpi-card"><div class="kpi-value">${esc(report.score ?? '—')}<span class="small muted">/100</span></div><div class="kpi-label">Score · Grade ${esc(grade || '—')}</div></div>
      <div class="kpi-card"><div class="kpi-value">${findings.length}</div><div class="kpi-label">Total Findings</div></div>
      <div class="kpi-card"><div class="kpi-value">${sevCount(findings, 'critical') + sevCount(findings, 'high')}</div><div class="kpi-label">Critical / High</div></div>
      <div class="kpi-card"><div class="kpi-value">${tiers.proven || 0}</div><div class="kpi-label">Proven Evidence</div></div>
      <div class="kpi-card"><div class="kpi-value">${flagged}</div><div class="kpi-label">Standards Flagged</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="strong">Severity breakdown</div>
        <div class="prop-bar my-2" id="ov-sev-bar"></div>
        <div class="small muted">Critical ${sevCount(findings, 'critical')} · High ${sevCount(findings, 'high')} · Medium ${sevCount(findings, 'medium')} · Low ${sevCount(findings, 'low')}</div>
      </div>
      <div class="card">
        <div class="strong">Evidence tiers</div>
        <div class="prop-bar my-2" id="ov-tier-bar"></div>
        <div class="small muted">Proven ${tiers.proven || 0} · Heuristic ${tiers.heuristic || 0} · Advisory ${tiers.advisory || 0}</div>
      </div>
    </div>
    <div class="card mt-3">
      <div class="risk-head">
        <span class="strong">Top 5 Priority Risks</span>
        <div class="risk-actions">
          <button type="button" class="btn btn-sm btn-ghost" data-action="goto-findings">View all findings</button>
          <button type="button" class="btn btn-sm btn-ghost" data-action="goto-standards">Standards matrix</button>
        </div>
      </div>
      ${topRisks.length ? topRisks.map(f => {
        const loc = `${f.file || ''}:${f.line || ''}`;
        return `
        <div class="risk-row">
          <span class="pill sev-${sevClass(f.severity)}">${sevClass(f.severity).toUpperCase()}</span>
          <span class="pill tier-${tierClass(f.evidenceTier)}">${tierClass(f.evidenceTier).toUpperCase()}</span>
          <button type="button" class="risk-title" data-action="open-finding" data-idx="${findings.indexOf(f)}">${esc(f.title || f.rule)}</button>
          <span class="mono muted risk-loc" title="${esc(loc)}">${esc(truncPath(loc))}</span>
        </div>`;
      }).join('') : '<p class="muted mt-2">No critical or high findings in this scan.</p>'}
      <p class="small muted mt-3">Scan status: ${partial ? 'PARTIAL — some agents failed; treat results as incomplete' : 'complete'}${job?.finishedAt ? ` · finished ${esc(job.finishedAt)}` : ''}</p>
    </div>`;
  barSegments(root.querySelector('#ov-sev-bar'), [
    { label: 'Critical', cls: 'critical', n: sevCount(findings, 'critical') },
    { label: 'High', cls: 'high', n: sevCount(findings, 'high') },
    { label: 'Medium', cls: 'medium', n: sevCount(findings, 'medium') },
    { label: 'Low', cls: 'low', n: sevCount(findings, 'low') },
    { label: 'Info', cls: 'info', n: sevCount(findings, 'info') },
  ]);
  barSegments(root.querySelector('#ov-tier-bar'), [
    { label: 'Proven', cls: 'proven', n: tiers.proven || 0 },
    { label: 'Heuristic', cls: 'heuristic', n: tiers.heuristic || 0 },
    { label: 'Advisory', cls: 'advisory', n: tiers.advisory || 0 },
  ]);
}
