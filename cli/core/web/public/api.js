/**
 * API client (UI-01): anti-CSRF header on every call, optional Bearer
 * token for remote-auth (tab-scoped sessionStorage only — never
 * persistent web storage), coalesced single token-modal prompt on 401,
 * background-poll suppression after an explicit cancel, polling helpers.
 */

const CLIENT_HEADER = 'x-praxis-client';
const CLIENT_VALUE = 'praxis-web';
let unauthorizedHandler = null;
let inflightAuth = null;    // single in-flight token-modal promise (coalesces concurrent 401s)
let authSuppressed = false; // user cancelled auth — background polls must not re-open the modal
const authListeners = new Set();

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

/** Subscribe to auth-suppression changes (app.js shows a clean "Sign in" button). */
export function onAuthSuppressed(fn) {
  authListeners.add(fn);
}

export function isAuthSuppressed() {
  return authSuppressed;
}

export function isAuthPending() {
  return Boolean(inflightAuth);
}

function setAuthSuppressed(v) {
  if (authSuppressed === v) return;
  authSuppressed = v;
  for (const fn of authListeners) {
    try { fn(v); } catch { /* listener errors must never break the API path */ }
  }
}

/**
 * Open (or join) the single token modal. Concurrent 401s share one modal.
 * `interactive: true` (a user-triggered action / Sign in button) clears a
 * previous cancel-suppression; background poll calls never re-open the modal
 * after an explicit cancel.
 */
export function requestAuth({ interactive = true } = {}) {
  if (!unauthorizedHandler) return Promise.resolve(null);
  if (inflightAuth) return inflightAuth;
  if (!interactive && authSuppressed) return Promise.resolve(null);
  if (interactive) setAuthSuppressed(false);
  inflightAuth = new Promise(resolve => {
    let settled = false;
    const done = (token) => {
      if (settled) return;
      settled = true;
      inflightAuth = null;
      resolve(token || null);
    };
    unauthorizedHandler(done);
  }).then(token => {
    if (!token) setAuthSuppressed(true);
    return token;
  });
  return inflightAuth;
}

export function getToken() {
  try { return sessionStorage.getItem('praxis-token') || null; } catch { return null; }
}

export function setToken(t) {
  try {
    if (t) sessionStorage.setItem('praxis-token', t);
    else sessionStorage.removeItem('praxis-token');
  } catch { /* private mode — token kept in memory only would not persist; acceptable */ }
}

async function doFetch(method, path, body) {
  const headers = { [CLIENT_HEADER]: CLIENT_VALUE };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const opts = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON error bodies surface as text */ }
  if (!res.ok) {
    const err = new Error(json?.error || text || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return json;
}

/**
 * `silent: true` marks a background poll call: it joins an already-open token
 * modal, opens one on the first 401, and stays quiet after the user cancels.
 * A user-initiated call (default) always re-opens the modal when auth is
 * missing, clearing any prior cancel suppression.
 */
export async function api(method, path, body, { silent = false, retried = false } = {}) {
  try {
    return await doFetch(method, path, body);
  } catch (err) {
    if (err.status === 401 && !retried && unauthorizedHandler) {
      const token = inflightAuth
        ? await inflightAuth
        : await requestAuth({ interactive: !silent });
      if (token) {
        setToken(token);
        return doFetch(method, path, body);
      }
    }
    throw err;
  }
}

/** Simple polling helper: runs fn every ms until stop() is called. */
export function poll(fn, ms) {
  let stopped = false;
  const tick = async () => {
    if (stopped) return;
    try { await fn(); } catch { /* polling must never crash the shell */ }
    if (!stopped) timer = setTimeout(tick, ms);
  };
  let timer = setTimeout(tick, ms);
  return () => { stopped = true; clearTimeout(timer); };
}
