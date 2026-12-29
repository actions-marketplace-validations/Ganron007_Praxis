/**
 * App bootstrap (UI-01): shell wiring, route registration, refresh loop.
 * Config is re-fetched on EVERY refresh (v2.1.0 stale-badge lesson):
 * the mode badge and LLM status always reflect the live server.
 */
import { api, poll, setUnauthorizedHandler, requestAuth, setToken, getToken, isAuthSuppressed, isAuthPending, onAuthSuppressed } from './api.js';
import { esc, toast, onAction, initDelegation } from './dom.js';
import { state, loadBootstrap } from './state.js';
import { registerRoute, setRouteContext, initRouter, go, renderCurrentView } from './router.js';
import { mountOverview } from './views/overview.js';
import { mountFindings, closeDrawer } from './views/findings.js';
import { mountStandards } from './views/standards.js';
import { mountInventory } from './views/inventory.js';
import { mountPortfolio } from './views/portfolio.js';
import { mountScans } from './views/scans.js';
import { showNewScanModal, showTokenModal, showFixPreview, closeFixModals } from './views/modals.js';

let prevJobStatuses = new Map();
// Signatures of what was last written into the topbar dropdowns / Scans view.
// The 3s poll must not rebuild nodes the user may be interacting with (an
// open <select> closes and a click is swallowed if its button is replaced
// between mousedown and mouseup — pre-publish QA polish catch).
let lastChromeProjectSig = null;
let lastChromeScanSig = null;
let lastScansJobsSig = null;

/** Change-detection signature for the job list (status + live progress). */
function jobsSignature(jobs) {
  return (jobs || []).map(j =>
    [j.id, j.status, j.progress?.done ?? '', j.progress?.total ?? '', j.progress?.current ?? '',
      j.hasResult ? '1' : '0', j.scanErrorCount ?? '', j.error ?? ''].join('|')).join('\n');
}

function renderChrome() {
  const cfg = state.config;
  if (!cfg) return;
  const badgeLabel = cfg.mode === 'fix-enabled'
    ? 'Fix Enabled (Loopback)'
    : cfg.mode === 'remote-auth'
      ? 'Remote Auth'
      : 'Loopback · Read-Only';
  const badge = document.getElementById('mode-badge');
  if (badge) badge.textContent = badgeLabel;
  const footer = document.getElementById('mode-footer-label');
  if (footer) {
    footer.textContent = cfg.mode === 'fix-enabled'
      ? 'Local Server · Fix Enabled'
      : cfg.mode === 'remote-auth'
        ? 'Remote Server · Auth Required'
        : 'Local Server';
  }
  const llmEl = document.getElementById('llm-status');
  if (llmEl) {
    const llm = cfg.llm;
    llmEl.innerHTML = llm?.configured
      ? `LLM: <strong>${esc(llm.provider || '')}</strong>${llm.model ? ` · ${esc(llm.model)}` : ''}`
      : 'Static Only — configure ~/.praxis/.env';
  }
  const pill = document.getElementById('partial-pill');
  if (pill) pill.hidden = state.selectedReport?.scanComplete !== false;
  // After an explicit auth cancel, polling stays quiet and a clean Sign in
  // button re-opens the token modal on demand.
  const signinBtn = document.getElementById('btn-signin');
  if (signinBtn) signinBtn.hidden = !isAuthSuppressed();
  const projSel = document.getElementById('project-select');
  if (projSel) {
    const current = projSel.value;
    const projSig = state.projects.map(p => `${p.id}|${p.name || ''}`).join('\n');
    if (projSig !== lastChromeProjectSig) {
      lastChromeProjectSig = projSig;
      projSel.innerHTML = `<option value="">Select project…</option>` + state.projects.map(p =>
        `<option value="${esc(p.id)}">${esc(p.name || p.id)}</option>`).join('');
    }
    const wanted = state.selectedReport?.projectId || current;
    if (wanted && state.projects.some(p => p.id === wanted) && projSel.value !== wanted) projSel.value = wanted;
  }
  const scanSel = document.getElementById('scan-select');
  if (scanSel) {
    const pid = state.selectedReport?.projectId || projSel?.value;
    const jobs = (state.jobs || []).filter(j => j.projectId === pid && j.hasResult);
    const scanSig = `${pid}\n` + jobs.map(j => `${j.id}|${j.status}`).join('\n');
    if (scanSig !== lastChromeScanSig) {
      lastChromeScanSig = scanSig;
      scanSel.innerHTML = jobs.length
        ? jobs.map(j => `<option value="${esc(j.id)}">${esc(j.id)} · ${esc(j.status)}</option>`).join('')
        : '<option value="">No scans</option>';
    }
    if (state.selectedReport?.jobId && scanSel.value !== state.selectedReport.jobId) scanSel.value = state.selectedReport.jobId;
  }
  const findingsCount = state.selectedReport?.findings?.length || 0;
  const navCounts = {
    findings: findingsCount || '',
    scans: (state.jobs || []).length || '',
    portfolio: (state.portfolio?.totals?.projects ?? state.projects.length) || '',
  };
  for (const [route, v] of Object.entries(navCounts)) {
    const el = document.getElementById(`nav-count-${route}`);
    if (el) el.textContent = v ? String(v) : '';
  }
}

export async function loadReport(projectId, jobId, { switchToFindings = false } = {}) {
  const data = await api('GET', `/api/jobs/${jobId}/report`);
  const project = state.projects.find(p => p.id === projectId);
  state.selectedReport = {
    ...(data.result || {}),
    projectId,
    jobId,
    projectName: project?.name || data.job?.projectName || '',
  };
  renderChrome();
  if (switchToFindings) go('findings');
  else renderCurrentView();
  return state.selectedReport;
}

async function triggerScan(projectId, opts = {}) {
  const body = {};
  if (opts.excludeTests) body.excludeTests = true;
  const res = await api('POST', `/api/projects/${projectId}/scan`, body);
  await refreshAll();
  return res;
}

async function registerAndScan(pathValue, { outputDir = null, excludeTests = false, scanAfter = true } = {}) {
  const res = await api('POST', '/api/projects', { path: pathValue, ...(outputDir ? { outputDir } : {}) });
  const projectId = res.project.id;
  await refreshAll();
  if (scanAfter) {
    await triggerScan(projectId, { excludeTests });
    go('scans');
  }
  return projectId;
}

async function cancelJob(jobId) {
  try {
    const res = await api('POST', `/api/jobs/${jobId}/cancel`);
    if (res?.cancelled) toast(`Job ${jobId} cancelled`);
    await refreshAll();
  } catch (err) {
    toast(`Cannot cancel job: ${err.message}`, 'error');
    await refreshAll();
  }
}

async function refreshAll() {
  // Do not start another unauthenticated request while the token modal is
  // pending or after the user explicitly cancels. Previously every 3s poll
  // issued three fresh 401s while the modal was open.
  if (isAuthPending() || isAuthSuppressed()) return;
  // Background poll calls are `silent`: they join an open token modal, open
  // one on the first 401, and stay quiet after an explicit cancel (no
  // 3-modal spam per poll against a remote server).
  try {
    state.config = await api('GET', '/api/config', undefined, { silent: true });
  } catch (err) {
    // Config is the auth canary. If it is unauthorized, projects/jobs would
    // only duplicate the same 401; wait for sign-in before polling them.
    if (err.status === 401) return;
  }
  try { state.projects = (await api('GET', '/api/projects', undefined, { silent: true })).projects || []; } catch {}
  let jobs = [];
  try { jobs = (await api('GET', '/api/jobs', undefined, { silent: true })).jobs || []; } catch {}
  const prev = prevJobStatuses;
  const next = new Map(jobs.map(j => [j.id, j.status]));
  let portfolioDirty = prev.size !== next.size || jobs.some(j => prev.get(j.id) !== j.status);
  state.jobs = jobs;
  renderChrome();
  // A running job for the selected project finishing → reload its report.
  // Cold start: when no report is selected yet, the first completed scan is
  // auto-selected so a first-time user who just ran a scan lands on a live
  // Overview/Findings/Standards/Inventory without picking a dropdown.
  for (const job of jobs) {
    const was = prev.get(job.id);
    const justFinished = job.status === 'done' && was !== 'done';
    const coldAuto = !state.selectedReport;
    if (justFinished && job.hasResult && (coldAuto || job.projectId === state.selectedReport?.projectId)) {
      try { await loadReport(job.projectId, job.id, { switchToFindings: false }); } catch {}
      if (coldAuto) break;
    }
  }
  prevJobStatuses = next;
  if (portfolioDirty) state.portfolio = null;
  // Never remount the view out from under an in-progress form entry: the 3s
  // poll used to discard typed scan/register paths mid-entry (Live-E2E catch:
  // a typed Risk path vanished before Start could be clicked).
  const active = document.activeElement;
  const typingInView = !!(active && active.closest?.('#view-root') && ['INPUT', 'SELECT', 'TEXTAREA'].includes(active.tagName));
  const modalOpen = !!document.getElementById('modal-backdrop');
  if (!modalOpen && !typingInView) {
    // Re-render only on actual change: re-mounting the view every poll could
    // replace a button between mousedown and mouseup and swallow the click
    // (pre-publish QA polish catch — the DOM stayed usable but one poll tick
    // landing mid-click dropped the event).
    const sig = jobsSignature(jobs);
    if (state.route === 'scans' && sig !== lastScansJobsSig) {
      lastScansJobsSig = sig;
      renderCurrentView();
    } else if (state.route === 'portfolio' && portfolioDirty) {
      renderCurrentView();
    }
  }
}

function init() {
  state.bootstrap = loadBootstrap();
  initDelegation();
  // Esc dismissal layering (topmost first): modal → drawer → mobile menu.
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape') return;
    if (document.querySelector('#modal-backdrop')) { closeFixModals(); return; }
    const drawer = document.getElementById('detail-drawer');
    if (drawer && !drawer.hidden) { closeDrawer(); return; }
    document.body.classList.remove('menu-open');
  });
  setUnauthorizedHandler((resolve) => showTokenModal(resolve));
  setRouteContext({ loadReport });
  onAuthSuppressed((suppressed) => {
    const b = document.getElementById('btn-signin');
    if (b) b.hidden = !suppressed;
  });

  registerRoute('overview', mountOverview);
  registerRoute('findings', mountFindings);
  registerRoute('standards', mountStandards);
  registerRoute('inventory', mountInventory);
  registerRoute('portfolio', mountPortfolio);
  registerRoute('scans', mountScans);

  onAction('nav', (ds) => go(ds.route));
  onAction('menu-open', () => document.body.classList.add('menu-open'));
  onAction('menu-close', () => document.body.classList.remove('menu-open'));
  onAction('open-new-scan', () => showNewScanModal(({ path, outputDir, excludeTests }) => {
    registerAndScan(path, { outputDir, excludeTests, scanAfter: true }).catch(err => toast(err.message, 'error'));
  }));
  onAction('goto-findings', () => go('findings'));
  onAction('goto-standards', () => go('standards'));
  onAction('sign-in', async () => {
    const token = await requestAuth({ interactive: true });
    if (!token) return;
    setToken(token);
    await refreshAll();
    renderCurrentView();
  });
  onAction('scan-project', async (ds) => {
    go('scans');
    try { await triggerScan(ds.projectId); }
    catch (err) { toast(`Scan failed: ${err.message}`, 'error'); }
  });
  onAction('register-project', async () => {
    const input = document.getElementById('portfolio-add-path');
    const path = input?.value?.trim();
    if (!path) { toast('Enter a local directory or Git URL', 'error'); return; }
    try {
      await registerAndScan(path, { scanAfter: false });
      state.portfolio = null;
      renderCurrentView();
      toast('Project registered');
    } catch (err) { toast(err.message, 'error'); }
  });
  onAction('launch-scan', async () => {
    const path = document.getElementById('scan-target-path')?.value?.trim();
    const outputDir = document.getElementById('scan-output-dir')?.value?.trim() || null;
    const excludeTests = !!document.getElementById('scan-exclude-tests')?.checked;
    if (!path) { toast('Enter a local directory or Git URL', 'error'); return; }
    try { await registerAndScan(path, { outputDir, excludeTests, scanAfter: true }); }
    catch (err) { toast(err.message, 'error'); }
  });
  onAction('load-report', async (ds) => {
    try { await loadReport(ds.projectId, ds.jobId, { switchToFindings: true }); }
    catch (err) { toast(err.message, 'error'); }
  });
  onAction('remove-project', async (ds) => {
    if (!window.confirm(`Remove project "${ds.name}"? Saved reports are kept on disk.`)) return;
    try {
      await api('DELETE', `/api/projects/${ds.projectId}`);
      if (state.selectedReport?.projectId === ds.projectId) state.selectedReport = null;
      state.portfolio = null;
      await refreshAll();
      renderCurrentView();
    } catch (err) { toast(err.message, 'error'); }
  });
  onAction('edit-output-dir', async (ds) => {
    const project = state.projects.find(p => p.id === ds.projectId);
    const next = window.prompt('Report output dir (empty = default scan-results):', project?.outputDir || '');
    if (next === null) return;
    try {
      await api('PATCH', `/api/projects/${ds.projectId}`, { outputDir: next.trim() || null });
      state.portfolio = null;
      await refreshAll();
      renderCurrentView();
      toast('Output dir updated');
    } catch (err) { toast(err.message, 'error'); }
  });
  document.addEventListener('praxis:cancel-job', (ev) => { cancelJob(ev.detail?.jobId); });
  document.addEventListener('praxis:rerender', () => renderCurrentView());

  onAction('fix-preview', async (ds) => {
    const projectId = state.selectedReport?.projectId;
    if (!projectId) { toast('Load a scan report first', 'error'); return; }
    try {
      const preview = await api('POST', `/api/projects/${projectId}/fix-preview`, {
        file: ds.file || '',
        line: Number(ds.line || 0),
        rule: ds.rule || '',
      });
      const project = state.projects.find(p => p.id === projectId);
      showFixPreview(preview, projectId, project?.root || '', async () => {
        await refreshAll();
      });
    } catch (err) {
      toast(`Fix preview failed: ${err.message}`, 'error');
    }
  });

  const projSel = document.getElementById('project-select');
  projSel?.addEventListener('change', async () => {
    const pid = projSel.value;
    const job = (state.jobs || []).filter(j => j.projectId === pid && j.hasResult).pop();
    if (job) { try { await loadReport(pid, job.id, { switchToFindings: false }); } catch {} }
    else renderChrome();
  });
  const scanSel = document.getElementById('scan-select');
  scanSel?.addEventListener('change', async () => {
    const jid = scanSel.value;
    const pid = state.selectedReport?.projectId || projSel?.value;
    if (jid && pid) { try { await loadReport(pid, jid, { switchToFindings: false }); } catch {} }
  });

  initRouter();
  const refresh = () => refreshAll().then(() => {
    // Deep-link: land on the selected report's findings when arriving with params.
    lastScansJobsSig = jobsSignature(state.jobs);
    renderCurrentView();
  }).catch(() => {});
  // Remote auth is known from the non-secret shell bootstrap, so prompt before
  // the first API call instead of generating an avoidable 401 console error.
  if (state.bootstrap.authRequired && !getToken()) {
    requestAuth({ interactive: true }).then(token => {
      if (token) setToken(token);
      refresh();
    });
  } else {
    refresh();
  }
  poll(() => refreshAll(), 3000);
}

if (typeof document !== 'undefined') {
  init();
}
