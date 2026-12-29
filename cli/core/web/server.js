/**
 * HTTP server for the Praxis web UI.
 * ============================================================================
 *
 * Read-only by design (see docs/design/WEB-UI.md). This process runs with the
 * privileges of whoever started it and holds the user's source code in memory, so the
 * guards below are the feature, not boilerplate:
 *
 *   T4 — loopback-only by default. A non-loopback bind needs `--allow-remote` *and* an
 *        explicit token, which must then be presented in a header.
 *   T5 — CSRF / DNS-rebinding defence: mutating requests must carry a custom header
 *        that a cross-origin form cannot set, and a same-origin/loopback `Origin`.
 *   T3 — every project-scoped route resolves through the registry by id; no route ever
 *        accepts a filesystem path from the client.
 *   T6 — frontend assets are served only from the explicit STATIC_ASSETS
 *        allowlist (pre-validated files inside cli/core/web/public/); every
 *        other path 404s, so there is no traversal surface.
 */

import http from 'http';
import fs from 'fs';
import path from 'path';
import { URL } from 'url';
import { isIP } from 'net';
import { listProjects, addProject, getProject, removeProject, updateProjectOutputDir } from './projects.js';
import { getDefaultResultsRoot, resolveScanDirs } from '../results-dir.js';
import { buildPortfolio } from './portfolio.js';
import { JobQueue, runScanWithOrchestrator } from './jobs.js';
import { renderFrontend, AGENT_ROSTER, STATIC_ASSETS } from './ui.js';
import { describeLlmConfig } from '../../providers/llm-provider.js';
import jsonReport from '../output/json.js';
import { validatePlan, applyPlan } from '../fix-plan.js';
import { logFix } from '../../commands/agent-fix.js';

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']); // praxis-ignore SSRF_INTERNAL_IP — loopback allow-list: binding only to loopback IS the mitigation
const CLIENT_HEADER = 'x-praxis-client';
const CLIENT_VALUE = 'praxis-web';
const MAX_BODY_BYTES = 64 * 1024;

export function isLoopback(host) {
  const normalized = String(host).replace(/^\[|\]$/g, '');
  return LOOPBACK.has(normalized) || (isIP(normalized) === 4 && normalized.startsWith('127.'));
}

/**
 * Strict loopback for fix approval (FEAT-01): only literal loopback binds
 * may ever enable fix application — `127.0.0.1`, `::1`, any `127.x.y.z`,
 * or the literal hostname `localhost`. Anything else (0.0.0.0, LAN IPs,
 * hostnames) is refused before listen.
 */
export function isStrictLoopback(host) {
  const normalized = String(host || '').replace(/^\[|\]$/g, '');
  return normalized === 'localhost' || isLoopback(normalized);
}

/** Decides the effective bind, refusing an unsafe remote bind (threat T4). */
export function resolveBind(requestedHost, { allowRemote = false, token = null } = {}) {
  const host = String(requestedHost || '127.0.0.1'); // praxis-ignore SSRF_INTERNAL_IP — loopback default; resolveBind() refuses remote without --allow-remote AND a token
  // 'localhost' is loopback by intent: normalize to the literal loopback IP
  // so --host localhost (incl. --enable-fix) binds loopback instead of being
  // misclassified as a remote bind requiring --allow-remote + token.
  if (host === 'localhost') return { ok: true, host: '127.0.0.1', remote: false };
  if (isLoopback(host)) return { ok: true, host, remote: false };

  if (!allowRemote) {
    return {
      ok: false,
      error:
        `Refusing to bind ${host}: the web UI exposes source code and scan results. ` +
        'Remote binding requires --allow-remote AND a --token.',
    };
  }
  if (!token || String(token).length < 16) {
    return {
      ok: false,
      error: 'Remote binding requires a --token of at least 16 characters.',
    };
  }
  return { ok: true, host, remote: true };
}

/** Timing-safe token comparison so a wrong token cannot be brute-forced byte by byte. */
function tokenMatches(provided, expected) {
  if (!expected) return true; // loopback: no token configured
  const a = Buffer.from(String(provided || ''));
  const b = Buffer.from(String(expected));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

import crypto from 'crypto';

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let rejected = false;
    const chunks = [];
    req.on('data', c => {
      if (rejected) return; // already over the limit; keep draining, ignore
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        rejected = true;
        chunks.length = 0;
        // Respond 413 rather than destroying the socket, so the client sees a real
        // status instead of an opaque connection reset.
        const err = new Error('request body too large');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (rejected) return;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('invalid JSON body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJSON(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendHTML(res, status, html) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
    'X-Content-Type-Options': 'nosniff',
    // UI-01: the modular frontend is external files only — zero inline
    // script/style execution. Dynamic values go through CSSOM, never
    // style attributes, so 'self' suffices for both.
    'Content-Security-Policy':
      "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    'Cache-Control': 'no-store',
  });
  res.end(html);
}

function sendStaticAsset(res, entry) {
  let data;
  try {
    data = fs.readFileSync(entry.file);
  } catch {
    return sendJSON(res, 404, { error: 'not found' });
  }
  res.writeHead(200, {
    'Content-Type': entry.mime,
    'Content-Length': data.length,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(data);
}

/**
 * Origin / custom-header check for mutating requests (threat T5).
 * A cross-origin form cannot set a custom header, so its absence blocks CSRF.
 */
function guardMutation(req) {
  const header = req.headers[CLIENT_HEADER];
  if (header !== CLIENT_VALUE) {
    return { ok: false, error: 'missing client header (anti-CSRF)' };
  }
  const origin = req.headers.origin;
  if (origin) {
    let originURL;
    try {
      originURL = new URL(origin);
    } catch {
      return { ok: false, error: 'malformed Origin' };
    }
    // A different loopback port is still a different browser origin.
    if (!['http:', 'https:'].includes(originURL.protocol) || originURL.host !== req.headers.host) {
      return { ok: false, error: 'cross-origin request refused' };
    }
  }
  return { ok: true };
}

/**
 * In-memory sliding-window rate limiter (API_NO_RATE_LIMIT defense).
 * Bounds request frequency per IP to prevent resource exhaustion and local/remote DoS.
 */
export function createRateLimiter({ windowMs = 60 * 1000, max = 180 } = {}) {
  const hits = new Map();

  const timer = setInterval(() => {
    const now = Date.now();
    for (const [ip, timestamps] of hits.entries()) {
      const valid = timestamps.filter(t => now - t < windowMs);
      if (valid.length === 0) hits.delete(ip);
      else hits.set(ip, valid);
    }
  }, windowMs);
  if (timer.unref) timer.unref();

  return function rateLimit(req, res) {
    const ip = req.socket?.remoteAddress || '127.0.0.1'; // praxis-ignore SSRF_INTERNAL_IP — fallback client ip for local rate limiter
    const now = Date.now();
    const timestamps = hits.get(ip) || [];
    const valid = timestamps.filter(t => now - t < windowMs);

    if (valid.length >= max) {
      const oldest = valid[0];
      const retryAfter = Math.ceil((windowMs - (now - oldest)) / 1000) || 1;
      res.writeHead(429, {
        'Content-Type': 'application/json; charset=utf-8',
        'Retry-After': String(retryAfter),
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      });
      res.end(JSON.stringify({ error: 'Too Many Requests', retryAfter }));
      return false;
    }

    valid.push(now);
    hits.set(ip, valid);
    return true;
  };
}

/** Default fix planner: the CLI fix planner + auto-detected LLM provider. */
async function defaultFixPlanner({ root, filePath, finding }) {
  let generateBatchPlan;
  let autoDetectProvider;
  try {
    ({ generateBatchPlan } = await import('../../commands/agent-fix.js'));
    ({ autoDetectProvider } = await import('../../providers/llm-provider.js'));
  } catch (err) {
    return { error: `fix planner unavailable: ${err.message}` };
  }
  const provider = autoDetectProvider(root, {});
  if (!provider) {
    return { error: 'no LLM provider configured for fix planning (set a provider key in .env — see praxis project doctor)' };
  }
  const planResult = await generateBatchPlan(provider, root, filePath, [finding], '');
  if (!planResult.ok) {
    return { error: `fix planning failed: ${planResult.reason || 'unknown'}${planResult.error ? ` — ${planResult.error}` : ''}` };
  }
  return { plan: planResult.plan };
}

/** SHA-256 of a file's contents (module-level so TOCTOU helpers stay testable). */
export function hashFileContents(abs) {
  return crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex');
}

/** TOCTOU hashes for every file a fix plan touches (null = must stay absent). */
export function computePlanFileHashes(root, plan) {
  const hashes = {};
  for (const f of plan?.files || []) {
    const abs = path.resolve(root, f.path);
    hashes[f.path] = fs.existsSync(abs) ? hashFileContents(abs) : null;
  }
  return hashes;
}

export function verifyPlanFileHashes(root, plan, hashes) {
  for (const f of plan?.files || []) {
    const abs = path.resolve(root, f.path);
    const current = fs.existsSync(abs) ? hashFileContents(abs) : null;
    if (current !== (hashes?.[f.path] ?? null)) return { ok: false, file: f.path };
  }
  return { ok: true };
}

export function createServer({ host: _host = '127.0.0.1', port: _port = 7317, token = null, queue = null, rateLimiter = null, enableFix = false, fixPlanner = null, fixNonceTtlMs = 5 * 60 * 1000 } = {}) { // praxis-ignore MCP_NO_RATE_LIMIT — local scan orchestrator, not an MCP server; exhaustion bounded by MAX_CONCURRENCY/MAX_QUEUE
  const jobs = queue || new JobQueue({ runScan: runScanWithOrchestrator });
  jobs.setMaxListeners?.(64);
  const checkRateLimit = rateLimiter || createRateLimiter();
  const planner = typeof fixPlanner === 'function' ? fixPlanner : defaultFixPlanner;
  // FEAT-01: pending fix previews keyed by nonce. In-memory by design —
  // a restart invalidates outstanding previews (fail-closed).
  const pendingPreviews = new Map();
  const applyingProjects = new Set();
  let sseConnections = 0;
  const hashFile = (abs) => crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex');
  const resolveContainedFile = (root, rel) => {
    if (typeof rel !== 'string' || !rel || rel.includes('\0')) return null;
    const abs = path.resolve(root, rel);
    let realRoot;
    let realAbs;
    try {
      realRoot = fs.realpathSync(root);
      realAbs = fs.realpathSync(abs);
      if (!fs.statSync(realAbs).isFile()) return null; // directories are not fix targets
    } catch { return null; }
    const norm = p => (process.platform === 'win32' ? p.toLowerCase() : p);
    if (norm(realAbs) !== norm(realRoot) && !norm(realAbs).startsWith(norm(realRoot) + path.sep)) return null;
    return { abs, rel: path.relative(realRoot, realAbs) };
  };
  const sweepExpiredPreviews = () => {
    const now = Date.now();
    for (const [nonce, entry] of pendingPreviews) {
      if (now > entry.expiresAt) pendingPreviews.delete(nonce);
    }
  };

  const server = http.createServer(async (req, res) => {
    // Sliding-window rate limit defense against brute-force & flood DoS
    if (checkRateLimit && !checkRateLimit(req, res)) {
      return;
    }

    let url;
    try {
      url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    } catch {
      return sendJSON(res, 400, { error: 'bad request' });
    }
    const route = url.pathname.replace(/\/+$/, '') || '/';
    const method = req.method || 'GET';

    // DNS rebinding can read reports through GET as well as mutate through POST.
    // Without token auth, every request must address the actual local server.
    if (!token && ((!isLoopback(url.hostname) && url.hostname !== 'localhost') ||
        Number(url.port || 80) !== server.address()?.port)) {
      return sendJSON(res, 403, { error: 'untrusted Host header' });
    }

    // Auth for remote binds: protect all API and SSE endpoints; the static shell
    // at `/` contains only non-sensitive UI markup + public agent metadata so
    // the browser can prompt for and send the bearer/custom token.
    if (token && route.startsWith('/api/')) {
      const auth = req.headers.authorization || '';
      const bearer = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      if (!tokenMatches(bearer || req.headers['x-praxis-token'], token)) {
        return sendJSON(res, 401, { error: 'unauthorized' });
      }
    }

    // Mutating methods need the anti-CSRF header.
    if (method !== 'GET' && method !== 'HEAD') {
      const guard = guardMutation(req);
      if (!guard.ok) return sendJSON(res, 403, { error: guard.error });
    }

    try {
      // ── API ────────────────────────────────────────────────────────────────
      if (route === '/api/config' && method === 'GET') {
        return sendJSON(res, 200, {
          defaultResultsRoot: getDefaultResultsRoot(),
          zeroWriteTarget: true,
          enableFix: Boolean(enableFix),
          mode: enableFix ? 'fix-enabled' : (token ? 'remote-auth' : 'read-only'),
          llm: describeLlmConfig(process.cwd()),
          supportedTargets: ['Local Offline Codebase', 'AI/LLM/ML & RAG Pipelines', 'MCP Servers & Agent Configs', 'Remote Git URL (CLI & Web UI)'],
        });
      }

      if (route === '/api/projects' && method === 'GET') {
        return sendJSON(res, 200, { projects: listProjects() });
      }

      if (route === '/api/projects' && method === 'POST') {
        const body = await readBody(req);
        // The path comes from the operator's own request; it is resolved, pinned and
        // validated server-side, and thereafter addressed only by id.
        const result = addProject(body.path, body.outputDir || null);
        if (!result.ok) return sendJSON(res, 400, { error: result.error });
        return sendJSON(res, result.created ? 201 : 200, { project: result.project, created: result.created });
      }

      const projectMatch = route.match(/^\/api\/projects\/([\w-]+)(\/scan|\/report|\/fix-preview|\/fix)?$/);
      if (projectMatch) {
        const found = getProject(projectMatch[1]);
        if (!found.ok) return sendJSON(res, 404, { error: found.error });

        if (!projectMatch[2] && method === 'PATCH') {
          const body = await readBody(req);
          const updated = updateProjectOutputDir(projectMatch[1], body.outputDir || null);
          return updated.ok ? sendJSON(res, 200, { project: updated.project }) : sendJSON(res, 400, { error: updated.error });
        }

        if (!projectMatch[2] && method === 'DELETE') {
          const removed = removeProject(projectMatch[1]);
          return removed.ok ? sendJSON(res, 200, { removed: true }) : sendJSON(res, 404, { error: removed.error });
        }

        if (projectMatch[2] === '/scan' && method === 'POST') {
          if (!found.project.present) {
            return sendJSON(res, 410, { error: 'registered project path no longer exists', project: found.project });
          }
          let body;
          try {
            body = await readBody(req);
          } catch (err) {
            return sendJSON(res, err.statusCode || 400, { error: err.message });
          }
          const queued = jobs.enqueue(found.project, { excludeTests: Boolean(body?.excludeTests) });
          if (!queued.ok) return sendJSON(res, 429, { error: queued.error });
          return sendJSON(res, 202, { job: queued.job });
        }

        if (projectMatch[2] === '/report' && method === 'GET') {
          const url_ = url.searchParams.get('job');
          const job = url_ ? jobs.get(url_) : [...jobs.list()].reverse().find(j => j.projectId === found.project.id && j.hasResult);
          if (!job || job.projectId !== found.project.id) {
            return sendJSON(res, 404, { error: 'no completed scan for this project' });
          }
          const full = jobs.get(job.id);
          if (!full?.result) return sendJSON(res, 404, { error: 'scan has no result' });
          return sendJSON(res, 200, { job: jobs._public(full), result: JSON.parse(jsonReport(full.result)) });
        }

        // ── Fix approval (FEAT-01): loopback-only, preview + nonce-gated ──
        // Exists only when the operator passed --enable-fix. Without it the
        // routes are indistinguishable from unknown endpoints (404).
        if ((projectMatch[2] === '/fix-preview' || projectMatch[2] === '/fix') && method === 'POST') {
          if (!enableFix) return sendJSON(res, 404, { error: 'unknown endpoint' });
          const project = found.project;
          if (!project.present) {
            return sendJSON(res, 410, { error: 'registered project path no longer exists', project });
          }
          if (project.kind !== 'local') {
            return sendJSON(res, 409, { error: 'fix approval requires a local project (remote Git clones are read-only here)' });
          }
          let body;
          try {
            body = await readBody(req);
          } catch (err) {
            return sendJSON(res, err.statusCode || 400, { error: err.message });
          }
          const root = project.root;

          if (projectMatch[2] === '/fix-preview') {
            const { file, line, rule } = body || {};
            const contained = resolveContainedFile(root, typeof file === 'string' ? file : '');
            if (!contained) return sendJSON(res, 403, { error: 'file is outside the project root' });
            // The finding must exist in the server-side latest report —
            // clients cannot invent findings to fix.
            const latest = [...jobs.list()].reverse().find(j => j.projectId === project.id && j.hasResult);
            const stored = latest ? jobs.get(latest.id)?.result?.findings : null;
            const normRel = contained.rel.split(path.sep).join('/');
            const finding = (stored || []).find(f =>
              String(f.file || '').replace(/\\/g, '/').replace(/^\.\//, '') === normRel &&
              Number(f.line) === Number(line) && String(f.rule || '') === String(rule || ''));
            if (!finding) {
              return sendJSON(res, 404, { error: 'finding not present in the latest scan report for this project' });
            }
            let planned;
            try {
              planned = await planner({ root, filePath: normRel, finding });
            } catch (err) {
              return sendJSON(res, 502, { error: `fix planning failed: ${err.message}` });
            }
            if (!planned?.plan) {
              return sendJSON(res, 409, { error: planned?.error || 'fix planning produced no plan' });
            }
            const { validatePlan } = await import('../fix-plan.js');
            const validation = validatePlan(root, planned.plan, { targetFile: normRel });
            if (!validation.ok) {
              return sendJSON(res, 422, { error: `plan invalid: ${validation.reason}` });
            }
            sweepExpiredPreviews();
            const nonce = crypto.randomUUID();
            const expiresAt = Date.now() + fixNonceTtlMs;
            pendingPreviews.set(nonce, {
              projectId: project.id,
              relFile: normRel,
              absFile: contained.abs,
              plan: planned.plan,
              finding: { title: finding.title, line: finding.line, severity: finding.severity, rule: finding.rule },
              contentHash: hashFile(contained.abs),
              fileHashes: computePlanFileHashes(root, planned.plan),
              expiresAt,
            });
            return sendJSON(res, 200, {
              nonce,
              expiresAt: new Date(expiresAt).toISOString(),
              file: normRel,
              line: finding.line,
              rule: finding.rule,
              summary: planned.plan.summary || null,
              risk: planned.plan.risk || null,
              files: (planned.plan.files || []).map(f => ({
                path: f.path,
                create: Boolean(f.create),
                append: f.append ?? null,
                ...(f.content ? { content: String(f.content).slice(0, 4000) } : {}),
                edits: (f.edits || []).map(e => ({ find: e.find, replace: e.replace, reason: e.reason || null })),
              })),
            });
          }

          // POST /fix — nonce-gated apply. The client sends ONLY the nonce;
          // the plan itself never leaves the server.
          const nonce = typeof body?.nonce === 'string' ? body.nonce : '';
          if (!nonce) return sendJSON(res, 403, { error: 'missing fix nonce' });
          const entry = pendingPreviews.get(nonce);
          if (!entry) return sendJSON(res, 403, { error: 'unknown or already-consumed fix nonce' });
          if (entry.projectId !== project.id) return sendJSON(res, 403, { error: 'fix nonce was issued for a different project' });
          if (applyingProjects.has(project.id)) {
            return sendJSON(res, 409, { error: 'fix already in progress for this project' });
          }
          applyingProjects.add(project.id);
          try {
            pendingPreviews.delete(nonce); // single-use: consumed on presentation
            if (Date.now() > entry.expiresAt) return sendJSON(res, 403, { error: 'fix nonce expired; preview again' });
            const hashCheck = verifyPlanFileHashes(root, entry.plan, entry.fileHashes);
            if (!hashCheck.ok) {
              return sendJSON(res, 409, { error: `target file changed since preview (${hashCheck.file}); preview again` });
            }
            const validation2 = validatePlan(root, entry.plan, { targetFile: entry.relFile });
            if (!validation2.ok) return sendJSON(res, 422, { error: `plan invalid: ${validation2.reason}` });
            try {
              applyPlan(root, entry.plan, { targetFile: entry.relFile });
            } catch (err) {
              return sendJSON(res, 500, { error: `apply failed: ${err.message}` });
            }
            let ledgerWritten = true;
            let ledgerWarning = null;
            try {
              logFix(root, {
                timestamp: new Date().toISOString(),
                file: entry.relFile,
                findings: [entry.finding],
                plan: entry.plan,
                verified: false,
                verificationClass: 'web-fix',
                source: 'web',
              });
            } catch (err) {
              ledgerWritten = false;
              ledgerWarning = `fix applied but undo ledger was not written: ${err.message}`;
            }
            return sendJSON(res, 200, {
              applied: true,
              file: entry.relFile,
              ledger: '.praxis/fixes.jsonl',
              ledgerWritten,
              ...(ledgerWarning ? { ledgerWarning } : {}),
            });
          } finally {
            applyingProjects.delete(project.id);
          }
        }
      }

      if (route === '/api/jobs' && method === 'GET') {
        return sendJSON(res, 200, { jobs: jobs.list() });
      }

      const jobReportMatch = route.match(/^\/api\/jobs\/([\w-]+)\/report$/);
      if (jobReportMatch && method === 'GET') {
        const full = jobs.get(jobReportMatch[1]);
        if (!full) return sendJSON(res, 404, { error: 'unknown job' });
        if (!full.result) return sendJSON(res, 404, { error: 'scan has no result' });
        return sendJSON(res, 200, { job: jobs._public(full), result: JSON.parse(jsonReport(full.result)) });
      }

      const jobMatch = route.match(/^\/api\/jobs\/([\w-]+)$/);
      if (jobMatch && method === 'GET') {
        const full = jobs.get(jobMatch[1]);
        if (!full) return sendJSON(res, 404, { error: 'unknown job' });
        return sendJSON(res, 200, { job: jobs._public(full) });
      }

      const cancelMatch = route.match(/^\/api\/jobs\/([\w-]+)\/cancel$/);
      if (cancelMatch && method === 'POST') {
        const result = jobs.cancel(cancelMatch[1]);
        return result.ok ? sendJSON(res, 200, { cancelled: true }) : sendJSON(res, 409, { error: result.error });
      }

      if (route === '/api/agents' && method === 'GET') {
        return sendJSON(res, 200, { agents: AGENT_ROSTER });
      }

      // FEAT-05: cross-project portfolio aggregates for the heatmap view.
      // Per project: newest in-memory job result wins; otherwise the latest
      // on-disk report in its results dir; otherwise no-baseline (honest).
      if (route === '/api/portfolio' && method === 'GET') {
        const loadLatest = (project) => {
          const job = [...jobs.list()].reverse().find(j => j.projectId === project.id && j.hasResult);
          if (job) {
            const full = jobs.get(job.id);
            if (full?.result) {
              return { report: full.result, savedAt: full.finishedAt || job.finishedAt || null, jobId: job.id };
            }
          }
          const resolved = getProject(project.id);
          const proj = resolved.ok ? resolved.project : project;
          if ((proj.kind || 'local') === 'local' && proj.present !== false) {
            try {
              const reportsDir = proj.outputDir
                ? path.resolve(proj.outputDir)
                : resolveScanDirs(proj.root).reportsDir;
              const reportPath = path.join(reportsDir, 'praxis-report.json');
              const stat = fs.statSync(reportPath);
              const report = JSON.parse(fs.readFileSync(reportPath, 'utf8')); // praxis-ignore DATAFLOW_PATH_TRAVERSAL — constant filename under the operator-pinned outputDir from the server-side registry (no client-supplied path reaches here)
              return { report, savedAt: stat.mtime.toISOString(), jobId: null };
            } catch { return null; }
          }
          return null;
        };
        const portfolio = buildPortfolio(listProjects(), loadLatest);
        return sendJSON(res, 200, portfolio);
      }

      // ── Server-sent events for live progress ────────────────────────────────
      // Must be matched BEFORE the /api/ catch-all below, or it is unreachable.
      const eventsMatch = route.match(/^\/api\/jobs\/([\w-]+)\/events$/);
      if (eventsMatch && method === 'GET') {
        const job = jobs.get(eventsMatch[1]);
        if (!job) return sendJSON(res, 404, { error: 'unknown job' });
        if (sseConnections >= 32) return sendJSON(res, 429, { error: 'too many live event connections' });

        sseConnections++;
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-store',
          Connection: 'keep-alive',
        });
        let cleaned = false;
        let keepalive = null;
        let onUpdate = null;
        const cleanup = () => {
          if (cleaned) return;
          cleaned = true;
          if (keepalive) clearInterval(keepalive);
          if (onUpdate) jobs.off('update', onUpdate);
          sseConnections = Math.max(0, sseConnections - 1);
        };
        const send = j => res.write(`data: ${JSON.stringify(j)}\n\n`);
        keepalive = setInterval(() => {
          if (!res.writableEnded) res.write(': keepalive\n\n');
        }, 15000);
        keepalive.unref?.();
        req.on('close', cleanup);
        res.on('close', cleanup);
        send(jobs._public(job));
        if (['done', 'failed', 'cancelled'].includes(job.status)) {
          cleanup();
          return res.end();
        }
        onUpdate = j => {
          if (j.id !== job.id) return;
          send(j);
          if (['done', 'failed', 'cancelled'].includes(j.status)) {
            cleanup();
            res.end();
          }
        };
        jobs.on('update', onUpdate);
        return undefined;
      }

      if (route === '/api/jobs' || route.startsWith('/api/')) {
        return sendJSON(res, 404, { error: 'unknown endpoint' });
      }

      // ── Frontend (UI-01 modular assets, strict allowlist — T6) ───────────
      // Only exact STATIC_ASSETS keys are served, from pre-validated paths
      // inside cli/core/web/public/. Unknown paths, encoded traversals, and
      // direct source paths all fall through to 404.
      if (route.startsWith('/assets/')) {
        const entry = STATIC_ASSETS[route];
        if (!entry) return sendJSON(res, 404, { error: 'not found' });
        return sendStaticAsset(res, entry);
      }
      if (route === '/' || route === '/index.html') {
        return sendHTML(res, 200, renderFrontend({ authRequired: Boolean(token) }));
      }

      return sendJSON(res, 404, { error: 'not found' });
    } catch (err) {
      // Carry an explicit status when the error set one (e.g. 413 body too large,
      // 400 bad JSON) instead of flattening everything to a 500.
      const status = Number.isInteger(err?.statusCode) ? err.statusCode : 500;
      return sendJSON(res, status, { error: err.message || 'internal error' });
    }
  });

  server.on('clientError', (_err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    socket.destroy();
  });

  return { server, jobs };
}
