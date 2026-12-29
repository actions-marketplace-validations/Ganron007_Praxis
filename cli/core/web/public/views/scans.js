/**
 * Scans & Activity (UI-01): launch form, live job progress with
 * queued-job cancel, and historical scan list with click-to-load.
 */
import { esc, onAction } from '../dom.js';
import { state } from '../state.js';

function statusPill(job) {
  if (job.status === 'done' && job.scanComplete === false) return '<span class="pill pill-warn">DONE (PARTIAL)</span>';
  const label = { done: 'DONE', running: 'RUNNING', queued: 'QUEUED', failed: 'FAILED', cancelled: 'CANCELLED' }[job.status] || String(job.status || '').toUpperCase();
  const cls = job.status === 'done' ? 'badge-ok' : job.status === 'failed' ? 'badge-fail' : job.status === 'cancelled' ? 'badge-skip' : 'pill-warn';
  return `<span class="pill ${cls}">${label}</span>`;
}

export function mountScans(root) {
  const jobs = [...(state.jobs || [])].reverse();
  root.innerHTML = `
    <div class="view-head"><h1 class="view-title">Scans &amp; Activity</h1><span class="view-sub">Launch, monitor, and revisit scans</span></div>
    <div class="card mb-4">
      <div class="strong mb-2">New scan</div>
      <div class="stack scan-form">
        <div class="form-field">
          <label class="flabel" for="scan-target-path">Target directory or Git URL</label>
          <input class="field" id="scan-target-path" type="text" placeholder="Local directory or Git URL" aria-label="Target directory or Git URL">
        </div>
        <div class="form-field">
          <label class="flabel" for="scan-output-dir">Report output dir (optional)</label>
          <input class="field" id="scan-output-dir" type="text" placeholder="Defaults to gitignored scan-results/" aria-label="Report output directory">
        </div>
        <label class="check-row small"><input type="checkbox" id="scan-exclude-tests"> Exclude test files from scan</label>
        <div><button type="button" class="btn btn-primary" data-action="launch-scan">Start scan</button></div>
      </div>
    </div>
    <div class="stack">
      ${jobs.length ? jobs.map(job => {
        const done = job.progress?.done || 0;
        const total = job.progress?.total || 0;
        return `<div class="card">
          <div class="row-flex scan-job-head">
            <span class="mono muted">${esc(job.id)}</span>
            <span class="strong">${esc(job.projectName || job.projectId || '')}</span>
            ${statusPill(job)}
            <span class="topbar-spacer"></span>
            ${job.hasResult ? `<button type="button" class="btn btn-sm" data-action="load-report" data-project-id="${esc(job.projectId)}" data-job-id="${esc(job.id)}">View Report</button>` : ''}
            ${(job.status === 'running' || job.status === 'queued') ? `<button type="button" class="btn btn-sm btn-ghost" data-action="cancel-job" data-job-id="${esc(job.id)}">Cancel</button>` : ''}
          </div>
          <progress class="bar mt-2" value="${done}" max="${Math.max(total, 1)}" aria-label="Scan progress"></progress>
          <div class="small muted mt-2">${total ? `${done}/${total} (${esc(job.progress?.current || '…')})` : esc(job.status)}${job.scanErrorCount ? ` · ${job.scanErrorCount} agent error(s)` : ''}${job.error ? ` · ${esc(job.error)}` : ''}</div>
        </div>`;
      }).join('') : '<div class="empty"><h3>No scans yet</h3><p>Start a scan above — live progress will stream here.</p></div>'}
    </div>`;
}

onAction('cancel-job', async (ds, el, ev) => {
  ev.preventDefault();
  document.dispatchEvent(new CustomEvent('praxis:cancel-job', { detail: { jobId: ds.jobId } }));
});
