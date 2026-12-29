/**
 * DOM helpers (UI-01): strict escaping, toasts, and the delegated
 * [data-action] event router. BUG-07 invariant: zero inline handlers —
 * every interactive element carries data-action/data-* attributes and a
 * single delegated listener dispatches to registered handlers.
 */

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const SEV_CLASSES = ['critical', 'high', 'medium', 'low', 'info'];
const TIER_CLASSES = ['proven', 'heuristic', 'advisory'];

/**
 * Closed-set class tokens (AGENTS.md invariant): a severity/tier value
 * from scan data must NEVER be interpolated into a class attribute raw —
 * only these literals may reach `sev-*` / `tier-*` classes.
 */
export function sevClass(sev) {
  const s = String(sev ?? '').toLowerCase();
  return SEV_CLASSES.includes(s) ? s : 'info';
}

export function tierClass(tier) {
  return TIER_CLASSES.includes(tier) ? tier : 'heuristic';
}

export function toast(msg, type = 'info') {
  const box = document.getElementById('toast-container');
  if (!box) return;
  const el = document.createElement('div');
  el.className = `toast toast-${type === 'error' ? 'error' : type === 'success' ? 'success' : 'info'}`;
  el.textContent = String(msg);
  box.appendChild(el);
  setTimeout(() => el.remove(), 5200);
}

export async function copyText(text, label = 'Text') {
  try {
    await navigator.clipboard.writeText(String(text));
    toast(`${label} copied`);
  } catch {
    toast(`Copy failed: ${(String(text || '')).slice(0, 80)}`, 'error');
  }
}

/** Middle-truncate a long path for table cells (full path via title/clip on hover). */
export function truncPath(p, max = 52) {
  const s = String(p || '');
  if (s.length <= max) return s;
  const head = Math.ceil(max * 0.4);
  const tail = max - head - 1;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

const handlers = new Map();

/** Register a delegated action handler: handler(dataset, element, event). */
export function onAction(name, fn) {
  handlers.set(name, fn);
}

export function initDelegation() {
  document.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-action]');
    if (!el) return;
    const fn = handlers.get(el.dataset.action);
    if (fn) fn(el.dataset, el, ev);
  });
  document.addEventListener('change', (ev) => {
    const el = ev.target.closest('[data-change]');
    if (!el) return;
    const fn = handlers.get(el.dataset.change);
    if (fn) fn(el.dataset, el, ev);
  });
  document.addEventListener('input', (ev) => {
    const el = ev.target.closest('[data-input]');
    if (!el) return;
    const fn = handlers.get(el.dataset.input);
    if (fn) fn(el.dataset, el, ev);
  });
  // Enter-to-submit for modal inputs: `data-submit="action"` dispatches the
  // named action handler (keeps zero inline handlers and the form-action
  // 'none' CSP — no <form> submit / navigation involved).
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter') return;
    const el = ev.target.closest('[data-submit]');
    if (!el) return;
    ev.preventDefault();
    const fn = handlers.get(el.dataset.submit);
    if (fn) fn(el.dataset, el, ev);
  });
}
