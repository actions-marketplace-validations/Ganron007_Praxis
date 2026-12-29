/**
 * Modals (UI-01): New Scan, Remote Token Auth, Fix Preview/Diff Approval.
 * All rendering is escaped template HTML with delegated [data-action]
 * handlers — zero inline handlers (BUG-07). Fix approval mirrors the
 * server contract: preview first (single-use nonce issued server-side),
 * the client sends ONLY the nonce; the button disables in flight and
 * every preview modal is removed on close (all-matches, final-QA fix).
 */
import { esc, onAction, toast } from '../dom.js';
import { api } from '../api.js';
import { state } from '../state.js';

function modalRoot() {
  return document.getElementById('modal-root');
}

// Every dismiss path (Cancel, Esc, backdrop click, opening another modal)
// must settle a pending Remote-Auth promise so `api()` never hangs waiting
// for a token modal that was closed.
let pendingTokenResolve = null;
function settlePendingToken(token = null) {
  const resolve = pendingTokenResolve;
  pendingTokenResolve = null;
  if (resolve) resolve(token);
}

export function closeAllModals() {
  settlePendingToken(null);
  const root = modalRoot();
  if (root) root.innerHTML = '';
}

function openModal(html) {
  closeAllModals();
  const root = modalRoot();
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.id = 'modal-backdrop';
  wrap.dataset.action = 'modal-backdrop-close';
  wrap.innerHTML = `<div class="modal-card" role="dialog" aria-modal="true">${html}</div>`;
  root.appendChild(wrap);
  return wrap;
}

/** New Scan modal: onSubmit({path, outputDir, excludeTests}) */
export function showNewScanModal(onSubmit) {
  const wrap = openModal(`
    <h2 class="drawer-title">New Scan</h2>
    <p class="muted small mb-3">Register a local directory or remote Git URL, then scan it. Target repositories remain strictly read-only.</p>
    <div class="stack">
      <div class="form-field">
        <label class="flabel" for="ns-path">Local directory or Git URL</label>
        <input class="field" id="ns-path" type="text" data-submit="new-scan-submit" placeholder="C:\\Projects\\MyApp or https://github.com/org/repo.git">
      </div>
      <div class="form-field">
        <label class="flabel" for="ns-outdir">Report output dir (optional)</label>
        <input class="field" id="ns-outdir" type="text" data-submit="new-scan-submit" placeholder="Defaults to gitignored scan-results/">
      </div>
      <label class="check-row small"><input type="checkbox" id="ns-exclude-tests"> Exclude test files from scan</label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-action="modal-close">Cancel</button>
      <button type="button" class="btn btn-primary" data-action="new-scan-submit">Register &amp; Scan</button>
    </div>`);
  pendingNewScan = onSubmit;
  const input = wrap.querySelector('#ns-path');
  if (input) input.focus();
}

let pendingNewScan = null;
onAction('new-scan-submit', () => {
  const path = document.getElementById('ns-path')?.value?.trim();
  const outputDir = document.getElementById('ns-outdir')?.value?.trim() || null;
  const excludeTests = !!document.getElementById('ns-exclude-tests')?.checked;
  if (!path) { toast('Enter a local directory or Git URL', 'error'); return; }
  const cb = pendingNewScan;
  pendingNewScan = null;
  closeAllModals();
  if (cb) cb({ path, outputDir, excludeTests });
});

/** Remote token modal: resolve(token|null) — wired through api.js 401 handler. */
export function showTokenModal(resolve) {
  const wrap = openModal(`
    <div class="modal-head">
      <img class="modal-brand-mark" src="/assets/praxis-mark.svg" alt="Praxis" width="28" height="36">
      <div>
        <div class="modal-eyebrow">Praxis</div>
        <h2 class="drawer-title">Remote Auth Required</h2>
      </div>
    </div>
    <p class="muted small mb-3">This remote Praxis server requires an access token (<span class="mono">--token</span>). Paste it to continue — it is kept only for this tab.</p>
    <div class="stack">
      <div class="form-field">
        <label class="flabel" for="token-input">Access token</label>
        <input class="field" id="token-input" type="password" data-submit="token-submit" autocomplete="current-password">
      </div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-action="token-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" data-action="token-submit">Connect</button>
    </div>`);
  pendingTokenResolve = resolve;
  const input = wrap.querySelector('#token-input');
  if (input) input.focus();
}

onAction('token-submit', () => {
  const v = document.getElementById('token-input')?.value?.trim() || null;
  const resolve = pendingTokenResolve;
  pendingTokenResolve = null;
  closeAllModals();
  if (resolve) resolve(v);
});
onAction('token-cancel', () => {
  closeAllModals();
});

/** Fix preview modal: preview from POST /fix-preview; onApprove(nonce) applies. */
let pendingFixNonce = null;
export function closeFixModals() {
  // Remove EVERY preview modal, not just the first id match (final-QA), and
  // settle any pending Remote-Auth modal (Esc / backdrop dismiss) so api()
  // never hangs on a closed modal.
  settlePendingToken(null);
  document.querySelectorAll('#modal-backdrop').forEach(m => m.remove());
  pendingFixNonce = null;
}

export function showFixPreview(preview, projectId, projectRootLabel, onApplied) {
  pendingFixNonce = preview.nonce;
  const filesHtml = (preview.files || []).map(f => {
    const edits = (f.edits || []).map(e => `
      <div class="diff-line diff-del">− ${esc(e.find)}</div>
      <div class="diff-line diff-add">+ ${esc(e.replace)}</div>`).join('');
    const create = f.create ? `<div class="diff-line"><pre>${esc(f.content || '')}</pre></div>` : '';
    const append = f.append ? `<div class="diff-line diff-add">+ append: ${esc(f.append)}</div>` : '';
    return `<div class="diff mb-3"><div class="diff-file">${esc(f.path)}</div>${create}${append}${edits}</div>`;
  }).join('');
  const wrap = openModal(`
    <h2 class="drawer-title">Preview fix — ${esc(preview.file)}:${esc(preview.line)} (${esc(preview.rule)})</h2>
    <p class="muted small mb-2">${esc(preview.summary || '')}</p>
    <div class="row-flex small muted mb-3 modal-meta">
      <span>Risk: <strong class="strong">${esc(preview.risk || 'unknown')}</strong></span>
      <span>Preview expires <span class="mono nowrap">${esc(preview.expiresAt || '')}</span></span>
    </div>
    ${filesHtml}
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-action="fix-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" data-action="fix-apply" data-project-id="${esc(projectId)}">Approve &amp; apply</button>
    </div>`);
  wrap.dataset.projectRoot = projectRootLabel || '';
  pendingFixApply = onApplied || null;
}

let pendingFixApply = null;
onAction('fix-cancel', () => closeFixModals());
onAction('fix-apply', async (ds, _el) => {
  const projectId = ds.projectId || state.selectedReport?.projectId;
  if (!pendingFixNonce || !projectId) { toast('No pending fix preview', 'error'); return; }
  const btn = document.querySelector('[data-action="fix-apply"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Applying…'; }
  const rootLabel = document.getElementById('modal-backdrop')?.dataset?.projectRoot || '';
  try {
    const res = await api('POST', `/api/projects/${projectId}/fix`, { nonce: pendingFixNonce });
    const cb = pendingFixApply;
    pendingFixApply = null;
    closeFixModals();
    const ledgerNote = res.ledgerWritten === false
      ? `Fix applied to ${res.file}, but the undo ledger was not written (${res.ledgerWarning || 'unknown error'}).`
      : `Fix applied to ${res.file} — ledgered in .praxis/fixes.jsonl (undo via CLI: praxis fix undo ${rootLabel}). Re-run the scan to refresh findings.`;
    toast(ledgerNote, res.ledgerWritten === false ? 'error' : 'success');
    if (cb) cb(res);
  } catch (err) {
    pendingFixApply = null;
    closeFixModals();
    toast(`Fix apply failed: ${err.message}`, 'error');
  }
});

onAction('modal-close', () => closeAllModals());
onAction('modal-backdrop-close', (_ds, el, ev) => {
  // Backdrop self-clicks only — clicks bubbling from the card must not close.
  // closeFixModals also clears any pending fix nonce (fail-closed on dismiss).
  if (ev?.target === el) closeFixModals();
});
