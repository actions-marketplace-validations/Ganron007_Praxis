/**
 * Hash router (UI-01): `#/overview`, `#/findings?projectId=…&jobId=…`, …
 * Mount/unmount per view; browser back/forward via hashchange.
 */
import { state } from './state.js';

const routes = new Map();
let routeCtx = null;

export function setRouteContext(ctx) {
  routeCtx = ctx;
}

export function registerRoute(name, mountFn) {
  routes.set(name, mountFn);
}

export function parseHash() {
  const raw = String(location.hash || '').replace(/^#\/?/, '');
  const [pathPart, queryPart] = raw.split('?');
  const route = routes.has(pathPart) ? pathPart : 'overview';
  return { route, params: new URLSearchParams(queryPart || '') };
}

export function go(route, params = {}) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  }
  const q = qs.toString();
  location.hash = `#/${route}${q ? `?${q}` : ''}`;
}

function renderCurrent() {
  const { route, params } = parseHash();
  // Only a real route change closes the mobile menu / detail drawer.
  // Same-route re-renders happen on every 3s poll (refreshAll) — closing
  // the menu there made it vanish under the user's finger (screenshot catch).
  const routeChanged = state.route !== route;
  state.route = route;
  document.querySelectorAll('.nav-item[data-route]').forEach(b => {
    b.classList.toggle('active', b.dataset.route === route);
  });
  if (routeChanged) {
    document.body.classList.remove('menu-open');
    document.getElementById('detail-drawer')?.setAttribute('hidden', '');
    document.getElementById('drawer-backdrop')?.setAttribute('hidden', '');
  }
  const root = document.getElementById('view-root');
  const mount = routes.get(route) || routes.get('overview');
  root.innerHTML = '';
  if (mount) mount(root, { ...routeCtx, params });
}

export function renderCurrentView() {
  renderCurrent();
}

export function initRouter() {
  window.addEventListener('hashchange', renderCurrent);
  renderCurrent();
}
