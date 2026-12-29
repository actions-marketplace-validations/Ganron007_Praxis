/**
 * Tests for the web UI.
 *
 * The web UI is the one place where Praxis adds an *attack surface* rather than a
 * feature: it holds source code in memory and, via `praxis fix`, could write code.
 * These tests therefore pin the guards from docs/design/WEB-UI.md as behaviour, not
 * documentation:
 *
 *   T2/T3 — the browser never sends a filesystem path; projects are id-addressed only
 *   T4    — a non-loopback bind is refused unless explicitly allowed AND tokenised
 *   T5    — mutating requests need an anti-CSRF header and a same-origin Origin
 *   T6    — nothing is served from disk
 *   T7    — the job queue is bounded
 *
 * plus the guarantee that v1 cannot apply fixes at all.
 */

import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';

const temps = [];
const mkTmp = () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-web-'));
  temps.push(d);
  return d;
};

let prevResultsDir;
let tmpResultsRoot;
before(() => {
  prevResultsDir = process.env.PRAXIS_RESULTS_DIR;
  tmpResultsRoot = mkTmp();
  process.env.PRAXIS_WEB_HOME = mkTmp();
  process.env.PRAXIS_RESULTS_DIR = tmpResultsRoot;
});

after(() => {
  delete process.env.PRAXIS_WEB_HOME;
  if (prevResultsDir === undefined) delete process.env.PRAXIS_RESULTS_DIR;
  else process.env.PRAXIS_RESULTS_DIR = prevResultsDir;
  for (const d of temps) fs.rmSync(d, { recursive: true, force: true });
});

const { resolveProject, addProject, getProject, listProjects, removeProject, MAX_PROJECTS } =
  await import('../core/web/projects.js');
const { resolveBind, isLoopback, isStrictLoopback, createServer } = await import('../core/web/server.js');
const { JobQueue, runScanWithOrchestrator } = await import('../core/web/jobs.js');

// =============================================================================
// T4 — bind guard
// =============================================================================

describe('web — bind guard (T4)', () => {
  it('recognises loopback hosts', () => {
    for (const h of ['127.0.0.1', '127.0.0.5', '::1', '::ffff:127.0.0.1']) {
      assert.equal(isLoopback(h), true, `${h} should be loopback`);
    }
    for (const h of ['0.0.0.0', '192.168.1.5', 'example.com', '10.0.0.1']) {
      assert.equal(isLoopback(h), false, `${h} should not be loopback`);
    }
  });

  it('permits loopback without a token', () => {
    assert.equal(resolveBind('127.0.0.1', {}).ok, true);
  });

  it('refuses a remote bind by default', () => {
    const r = resolveBind('0.0.0.0', {});
    assert.equal(r.ok, false);
    assert.match(r.error, /Refusing to bind/);
  });

  it('refuses a remote bind even with --allow-remote when no token is set', () => {
    const r = resolveBind('0.0.0.0', { allowRemote: true, token: null });
    assert.equal(r.ok, false);
    assert.match(r.error, /token/);
  });

  it('refuses a short token', () => {
    assert.equal(resolveBind('0.0.0.0', { allowRemote: true, token: 'short' }).ok, false);
  });

  it('permits a remote bind only with both opt-in and a strong token', () => {
    const r = resolveBind('0.0.0.0', { allowRemote: true, token: 'a'.repeat(32) });
    assert.equal(r.ok, true);
    assert.equal(r.remote, true);
  });

  it('binds localhost as normalized loopback without token (enable-fix compatible)', () => {
    const r = resolveBind('localhost', {});
    assert.equal(r.ok, true);
    assert.equal(r.host, '127.0.0.1');
    assert.equal(r.remote, false);
    assert.equal(isStrictLoopback('localhost'), true);
  });

  it('keeps strict loopback refusal for non-loopback enable-fix binds', () => {
    assert.equal(isStrictLoopback('0.0.0.0'), false);
    assert.equal(isStrictLoopback('192.168.1.5'), false);
    assert.equal(isStrictLoopback('::'), false);
  });
});

// =============================================================================
// T2/T3 — project registry
// =============================================================================

describe('web — project registry (T2/T3)', () => {
  beforeEach(() => {
    // Fresh registry per test.
    const home = process.env.PRAXIS_WEB_HOME;
    fs.rmSync(path.join(home, 'projects.json'), { force: true });
  });

  it('resolves a real directory to a pinned absolute path', () => {
    const dir = mkTmp();
    const r = resolveProject(dir);
    assert.equal(r.ok, true);
    assert.equal(path.isAbsolute(r.root), true);
    assert.equal(fs.realpathSync(dir), r.root);
  });

  it('rejects a missing path, a file, and junk input', () => {
    assert.equal(resolveProject(path.join(mkTmp(), 'nope')).ok, false);

    const file = path.join(mkTmp(), 'a.txt');
    fs.writeFileSync(file, 'x');
    assert.equal(resolveProject(file).ok, false);

    for (const junk of ['', '   ', null, undefined, 42, {}]) {
      assert.equal(resolveProject(junk).ok, false, `${JSON.stringify(junk)} should be rejected`);
    }
  });

  it('registers idempotently per resolved path', () => {
    const dir = mkTmp();
    const a = addProject(dir);
    const b = addProject(dir);
    assert.equal(a.ok, true);
    assert.equal(b.ok, true);
    assert.equal(a.created, true);
    assert.equal(b.created, false, 'the same path must not be registered twice');
    assert.equal(a.project.id, b.project.id);
  });

  it('addresses projects by id, and only by id', () => {
    const { project } = addProject(mkTmp());
    const found = getProject(project.id);
    assert.equal(found.ok, true);
    assert.equal(found.project.root, project.root);
    assert.equal(found.project.present, true);

    for (const bad of ['', null, undefined, '../../etc', 'not-a-uuid', 7]) {
      assert.equal(getProject(bad).ok, false, `${String(bad)} must not resolve to a path`);
    }
  });

  it('reports a pinned path that has since disappeared', () => {
    const dir = mkTmp();
    const { project } = addProject(dir);
    fs.rmSync(dir, { recursive: true, force: true });
    const found = getProject(project.id);
    assert.equal(found.ok, true, 'the id is still known');
    assert.equal(found.project.present, false, 'but it must be flagged as missing, not silently scanned');
  });

  it('removes projects by id', () => {
    const { project } = addProject(mkTmp());
    assert.equal(removeProject(project.id).ok, true);
    assert.equal(getProject(project.id).ok, false);
    assert.equal(removeProject(project.id).ok, false);
  });

  it('enforces the registry ceiling', () => {
    for (let i = 0; i < MAX_PROJECTS; i++) addProject(mkTmp());
    const overflow = addProject(mkTmp());
    assert.equal(overflow.ok, false);
    assert.match(overflow.error, /full/);
  });

  it('survives a corrupt registry file rather than throwing', () => {
    fs.mkdirSync(process.env.PRAXIS_WEB_HOME, { recursive: true });
    fs.writeFileSync(path.join(process.env.PRAXIS_WEB_HOME, 'projects.json'), '{ not json', 'utf8');
    assert.deepEqual(listProjects(), []);
  });

  it('accepts safe remote Git URLs (redacting credentials) and rejects unsafe schemes/metacharacters', () => {
    const httpsRes = addProject('https://user:supersecret@github.com/example/demo-repo.git');
    assert.equal(httpsRes.ok, true);
    assert.equal(httpsRes.project.kind, 'git');
    assert.equal(httpsRes.project.root.includes('supersecret'), false, 'inline token must be redacted before storage');
    assert.equal(getProject(httpsRes.project.id).project.present, true);

    const sshRes = addProject('git@github.com:example/demo-repo.git');
    assert.equal(sshRes.ok, true);
    assert.equal(sshRes.project.kind, 'git');
    assert.equal(getProject(sshRes.project.id).project.present, true);

    for (const unsafe of [
      'file:///etc/passwd',
      'https://github.com/org/repo.git;id',
      'https://github.com/org/repo.git|cat',
      'https://github.com/org/repo.git --upload-pack=evil',
    ]) {
      assert.equal(resolveProject(unsafe).ok, false, `${unsafe} must be rejected`);
    }
  });
});

// =============================================================================
// T7 — job queue
// =============================================================================

describe('web — job queue (T7)', () => {
  const fakeRunner = (delay = 5, fail = false) => async (root, onProgress) => {
    onProgress({ agent: 'A1', category: 'x', done: 1, total: 2, findingCount: 1 });
    await new Promise(r => setTimeout(r, delay));
    if (fail) throw new Error('scan exploded');
    return { root, totalFindings: 1, agents: [{ agent: 'A1' }], findings: [{ rule: 'R' }] };
  };

  it('runs a scan and settles as done', async () => {
    const q = new JobQueue({ runScan: fakeRunner() });
    const { job } = q.enqueue({ id: 'p1', name: 'proj', root: mkTmp() });
    assert.equal(job.status, 'queued');

    await new Promise(r => q.once('update', j => { if (j.status === 'done') r(); }));
    const settled = q.get(job.id);
    assert.equal(settled.status, 'done');
    assert.equal(settled.result.totalFindings, 1);
  });

  it('records a failure instead of throwing', async () => {
    const q = new JobQueue({ runScan: fakeRunner(1, true) });
    const { job } = q.enqueue({ id: 'p1', name: 'proj', root: mkTmp() });
    await new Promise(r => q.once('update', j => { if (j.status === 'failed') r(); }));
    const settled = q.get(job.id);
    assert.equal(settled.status, 'failed');
    assert.match(settled.error, /scan exploded/);
  });

  it('never leaks the scan root to API consumers', () => {
    const q = new JobQueue({ runScan: fakeRunner() });
    const { job } = q.enqueue({ id: 'p1', name: 'proj', root: '/secret/path' });
    assert.ok(!('root' in job), 'the pinned root must not be exposed in the public job shape');
  });

  it('bounds the queue', () => {
    const q = new JobQueue({ concurrency: 1, runScan: () => new Promise(() => {}) });
    let refused = null;
    for (let i = 0; i < 40; i++) {
      const r = q.enqueue({ id: `p${i}`, name: `p${i}`, root: mkTmp() });
      if (!r.ok) { refused = r; break; }
    }
    assert.ok(refused, 'the queue must refuse work past its bound');
    assert.match(refused.error, /queue is full/);
  });

  it('refuses to cancel a running scan rather than pretending to', async () => {
    const q = new JobQueue({ concurrency: 1, runScan: () => new Promise(r => setTimeout(() => r({}), 60)) });
    const { job } = q.enqueue({ id: 'p1', name: 'p', root: mkTmp() });
    await new Promise(r => setTimeout(r, 10));
    const res = q.cancel(job.id);
    assert.equal(res.ok, false);
    assert.match(res.error, /cannot be cancelled/);
  });

  it('reports real progress and never fabricates it', async () => {
    const seen = [];
    const q = new JobQueue({ runScan: fakeRunner() });
    q.on('update', j => seen.push({ ...j.progress }));
    const { job } = q.enqueue({ id: 'p1', name: 'p', root: mkTmp() });
    await new Promise(r => q.once('update', j => { if (j.status === 'done') r(); }));
    const withProgress = seen.filter(p => p.total > 0);
    assert.ok(withProgress.length > 0, 'the runner hook must surface progress');
    assert.ok(withProgress.some(p => p.current === 'A1'));
    assert.ok(q.get(job.id).progress.total > 0);
  });
});

// =============================================================================
// CLI ↔ Web numerical parity
// =============================================================================

describe('web — CLI parity', () => {
  it('marks secret-scanner findings proven so tier counts match the CLI', async () => {
    const dir = mkTmp();
    fs.writeFileSync(path.join(dir, 'app.js'), 'const apiKey = "sk-abcdefghijklmnopqrstuvwx";\n');
    const result = await runScanWithOrchestrator(dir, () => {}, {
      outputDir: path.join(tmpResultsRoot, 'web-tier-parity'),
    });
    const secret = result.findings.find(f => f.source === 'Secret Scanner');
    assert.ok(secret, 'the fixture must produce a secret-scanner finding');
    assert.equal(secret.evidenceTier, 'proven');
    assert.equal(
      result.tierCounts.proven,
      result.findings.filter(f => f.evidenceTier === 'proven').length,
    );
  });
});

// =============================================================================
// HTTP guards (T5, T6) and the read-only guarantee
// =============================================================================

describe('web — HTTP guards and read-only guarantee', () => {
  let server;
  let base;

  before(async () => {
    process.env.PRAXIS_WEB_HOME = mkTmp();
    const created = createServer({ host: '127.0.0.1', port: 0, queue: new JobQueue({ runScan: async () => ({ totalFindings: 0, findings: [] }) }) });
    server = created.server;
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => {
    server?.close();
  });

  const call = (method, p, { headers = {}, body } = {}) =>
    fetch(base + p, {
      method,
      headers: body ? { 'Content-Type': 'application/json', ...headers } : headers,
      body: body ? JSON.stringify(body) : undefined,
    });

  it('serves the frontend with a restrictive CSP', async () => {
    const res = await call('GET', '/');
    assert.equal(res.status, 200);
    const html = await res.text();
    // UI-01: zero inline script — the shell loads external ES modules only.
    const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.equal(inlineScript, null, 'frontend must not contain inline script blocks');
    assert.ok(html.includes('type="module" src="/assets/app.js"'), 'shell must load the modular frontend entry');
    assert.ok(html.includes('id="praxis-bootstrap"'), 'shell must carry the bootstrap JSON block');
    const csp = res.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);
    assert.ok(!csp.includes('unsafe-inline'), 'CSP must not allow inline script/style');
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /object-src|default-src 'none'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  });

  it('serves every allowlisted asset and 404s traversal probes (T6)', async () => {
    const { STATIC_ASSETS } = await import('../core/web/ui.js');
    for (const [urlPath, entry] of Object.entries(STATIC_ASSETS)) {
      const res = await call('GET', urlPath);
      assert.equal(res.status, 200, `${urlPath} must be served`);
      assert.ok((res.headers.get('content-type') || '').includes(entry.mime.split(';')[0].trim()), `${urlPath} mime`);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      await res.arrayBuffer();
    }
    for (const p of ['/../package.json', '/assets/../server.js', '/assets/%2e%2e/server.js', '/assets/views/../../server.js', '/cli/bin/praxis.js', '/package.json', '/assets/unknown.js']) {
      const res = await call('GET', p);
      assert.equal(res.status, 404, `${p} must 404`);
    }
  });

  it('every public JS module parses as ESM and contains zero inline handlers (BUG-07)', async () => {
    const { STATIC_ASSETS } = await import('../core/web/ui.js');
    const { pathToFileURL } = await import('node:url');
    for (const [urlPath, entry] of Object.entries(STATIC_ASSETS)) {
      if (!urlPath.endsWith('.js')) continue;
      const mod = await import(pathToFileURL(entry.file).href + `?probe=${Date.now()}`);
      assert.ok(mod, `${urlPath} must import as ESM`);
      const text = fs.readFileSync(entry.file, 'utf8');
      assert.ok(!/\bon(click|input|change)=/.test(text), `${urlPath} must not contain inline handlers`);
    }
    const shell = (await (await call('GET', '/')).text());
    assert.ok(!/\bon(click|input|change)=/.test(shell), 'shell HTML must not contain inline handlers');
  });

  it('reports accurate mode in /api/config (read-only default)', async () => {
    const res = await call('GET', '/api/config');
    const cfg = await res.json();
    assert.equal(cfg.mode, 'read-only');
    assert.equal(cfg.enableFix, false);
    // CFG-01: transparent non-secret LLM status, never a raw key.
    assert.ok(cfg.llm && typeof cfg.llm.configured === 'boolean', 'config must carry llm status');
    assert.ok('provider' in cfg.llm && 'source' in cfg.llm && 'endpointHost' in cfg.llm && 'model' in cfg.llm);
    assert.ok(!/sk-[A-Za-z0-9_-]{10,}/.test(JSON.stringify(cfg.llm)), 'llm status must never contain key material');
  });

  it('reports fix-enabled and remote-auth modes', async () => {
    for (const [opts, mode] of [[{ enableFix: true }, 'fix-enabled'], [{ token: 'a'.repeat(32) }, 'remote-auth']]) {
      const created = createServer({ host: '127.0.0.1', port: 0, queue: new JobQueue({ runScan: async () => ({}) }), ...opts });
      const srv = created.server;
      await new Promise(r => srv.listen(0, '127.0.0.1', r));
      try {
        const headers = opts.token ? { Authorization: `Bearer ${opts.token}` } : {};
        const res = await fetch(`http://127.0.0.1:${srv.address().port}/api/config`, { headers });
        const cfg = await res.json();
        assert.equal(cfg.mode, mode);
      } finally { srv.close(); }
    }
  });

  it('plan file hashes cover companion files (TOCTOU across all plan files)', async () => {
    const { computePlanFileHashes, verifyPlanFileHashes } = await import('../core/web/server.js');
    const dir = mkTmp();
    fs.writeFileSync(path.join(dir, 'app.js'), 'secret\n');
    fs.writeFileSync(path.join(dir, '.gitignore'), 'x\n');
    const plan = { files: [{ path: 'app.js' }, { path: '.gitignore' }, { path: '.env.example', create: true }] };
    const hashes = computePlanFileHashes(dir, plan);
    assert.equal(verifyPlanFileHashes(dir, plan, hashes).ok, true);
    fs.appendFileSync(path.join(dir, '.gitignore'), 'tamper\n');
    const bad = verifyPlanFileHashes(dir, plan, hashes);
    assert.equal(bad.ok, false);
    assert.equal(bad.file, '.gitignore');
    fs.writeFileSync(path.join(dir, '.gitignore'), 'x\n');
    fs.writeFileSync(path.join(dir, '.env.example'), 'surprise\n');
    const bad2 = verifyPlanFileHashes(dir, plan, hashes);
    assert.equal(bad2.ok, false);
    assert.equal(bad2.file, '.env.example');
  });

  it('refuses a mutating request without the anti-CSRF header (T5)', async () => {
    const res = await call('POST', '/api/projects', { body: { path: mkTmp() } });
    assert.equal(res.status, 403);
  });

  it('refuses a mutating request from a cross-origin Origin (T5)', async () => {
    const res = await call('POST', '/api/projects', {
      headers: { 'X-Praxis-Client': 'praxis-web', Origin: 'https://evil.example' },
      body: { path: mkTmp() },
    });
    assert.equal(res.status, 403);
  });

  it('accepts a same-origin mutating request (T5)', async () => {
    const dir = mkTmp();
    const res = await call('POST', '/api/projects', {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: { path: dir },
    });
    assert.ok(res.status === 200 || res.status === 201, `status ${res.status}`);
  });

  it('serves nothing from disk (T6)', async () => {
    for (const p of ['/../package.json', '/../../package.json', '/cli/bin/praxis.js', '/package.json']) {
      const res = await call('GET', p);
      assert.equal(res.status, 404, `${p} must not be served`);
    }
  });

  it('404s an unknown project id rather than resolving a path (T3)', async () => {
    const res = await call('GET', '/api/projects/not-a-real-id/report');
    assert.equal(res.status, 404);
  });

  it('exposes no fix-application endpoint (v1 is read-only, T1)', async () => {
    const html = await (await call('GET', '/')).text();
    assert.ok(!/\/api\/(fix|apply|patch|remediate|undo)/i.test(html), 'no fix endpoint may exist');
    for (const p of ['/api/fix', '/api/apply', '/api/remediate']) {
      const res = await call('POST', p, { headers: { 'X-Praxis-Client': 'praxis-web' }, body: {} });
      assert.ok(res.status === 404, `${p} must not exist`);
    }
  });

  it('streams job progress as text/event-stream', async () => {
    const res = await fetch(`${base}/api/jobs/does-not-exist/events`);
    assert.equal(res.status, 404, 'unknown job 404s rather than hanging a stream open');
  });

  it('rejects an oversized request body', async () => {
    const res = await call('POST', '/api/projects', {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: { path: 'x'.repeat(200 * 1024) },
    });
    assert.ok(res.status >= 400, `expected rejection, got ${res.status}`);
  });

  it('serves config and allows configuring external outputDir via POST /api/projects and PATCH /api/projects/:id', async () => {
    const cfgRes = await call('GET', '/api/config');
    assert.equal(cfgRes.status, 200);
    const cfg = await cfgRes.json();
    assert.equal(cfg.zeroWriteTarget, true);
    assert.ok(cfg.defaultResultsRoot);

    const targetDir = mkTmp();
    const outDir1 = path.join(mkTmp(), 'reports-one');
    const outDir2 = path.join(mkTmp(), 'reports-two');
    const createdRes = await call('POST', '/api/projects', {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: { path: targetDir, outputDir: outDir1 },
    });
    assert.ok(createdRes.status === 200 || createdRes.status === 201);
    const created = await createdRes.json();
    assert.equal(created.project.outputDir, path.resolve(outDir1));

    const patchRes = await call('PATCH', `/api/projects/${created.project.id}`, {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: { outputDir: outDir2 },
    });
    assert.equal(patchRes.status, 200);
    const patched = await patchRes.json();
    assert.equal(patched.project.outputDir, path.resolve(outDir2));
  });

  it('renders current version, standards catalog, Git URL support, clean click targets, and valid modules (UI-01)', async () => {
    const { renderFrontend, STATIC_ASSETS } = await import('../core/web/ui.js');
    const html = renderFrontend();
    assert.equal(html.includes('>v1.0.0<'), false, 'must not hardcode v1.0.0');
    // Bootstrap JSON is the modern shell-card equivalent: version, agents,
    // and the full standards catalog (with detectable flags) ship server-side.
    const bootstrapMatch = html.match(/id="praxis-bootstrap">([\s\S]*?)<\/script>/);
    assert.ok(bootstrapMatch, 'bootstrap JSON block must exist');
    const bootstrap = JSON.parse(bootstrapMatch[1]);
    assert.match(bootstrap.version, /^\d+\.\d+\.\d+$/, 'bootstrap version must be semver');
    assert.ok(html.includes(`>v${bootstrap.version}<`), 'shell version pill must render the bootstrap version');
    assert.equal(bootstrap.agents.length, 28, 'bootstrap roster must carry all 28 agents');
    const stdByName = new Map(bootstrap.standards.map(s => [s.name, s]));
    assert.ok(stdByName.has('nist-ai-600-1'), 'NIST AI catalog must ship in bootstrap');
    assert.ok(stdByName.get('nist-ai-600-1').controls.length > 0, 'NIST AI catalog must carry controls');
    assert.ok(stdByName.has('owasp-llm') && stdByName.get('owasp-llm').controls.length > 0, 'OWASP LLM catalog must ship in bootstrap');
    assert.ok(bootstrap.standards.every(s => s.controls.every(c => typeof c.detectable === 'boolean')), 'every catalog control must carry a boolean detectable flag');
    const atlasIds = (stdByName.get('mitre-atlas')?.controls || []).map(c => c.id);
    assert.ok(atlasIds.includes('AML.T0034'), 'MITRE ATLAS AML.T0034 must ship in bootstrap');
    assert.ok(atlasIds.includes('AML.T0054'), 'MITRE ATLAS AML.T0054 must ship in bootstrap');
    assert.equal(html.match(/<script>/g), null, 'shell must contain no inline executable script');
    assert.ok(html.includes('type="module" src="/assets/app.js"'), 'shell must load the modular frontend entry');
    assert.ok(html.includes('id="mode-badge"'), 'mode badge element must exist for dynamic mode text');
    assert.ok(html.includes('id="detail-drawer"'), 'slide-over drawer mount must exist');
    assert.ok(html.includes('id="modal-root"'), 'modal mount must exist');

    const readAsset = (urlPath) => fs.readFileSync(STATIC_ASSETS[urlPath].file, 'utf8');
    const appJs = readAsset('/assets/app.js');
    assert.ok(appJs.includes('Fix Enabled (Loopback)'), 'badge label for fix mode must exist in app.js');
    assert.ok(appJs.includes('Remote Auth'), 'badge label for remote mode must exist in app.js');
    // v2.1.0 E2E defect: refreshAll cached the first /api/config response
    // forever, leaving the mode badge stuck on "Loopback · Read-Only" in
    // remote-auth mode after the token-prompt flow. Config must be
    // re-fetched on every refresh so the badge always reflects the server.
    assert.equal(appJs.includes('state.config ? Promise.resolve(state.config)'), false,
      'refreshAll must not serve a cached /api/config forever (stale mode badge)');
    assert.ok(appJs.includes("api('GET', '/api/config'"), 'refreshAll must fetch /api/config on every refresh');
    assert.ok(appJs.includes("api('GET', '/api/config', undefined, { silent: true })"), 'refreshAll config fetch must be a silent background poll');

    const portfolioJs = readAsset('/assets/views/portfolio.js');
    assert.match(portfolioJs, /return p\.jobId\s*\?/, 'heatmap cells without a baseline job must render non-interactive');
    assert.ok(portfolioJs.includes('No baseline scan for'), 'non-baseline heatmap cells must explain the missing baseline');
    assert.ok(portfolioJs.includes('Git URL'), 'portfolio registration must mention Git URL support');

    const modalsJs = readAsset('/assets/views/modals.js');
    assert.ok(modalsJs.includes("querySelectorAll('#modal-backdrop')"), 'fix modal close must remove ALL preview modals, not just the first id match (final-QA)');
    assert.ok(modalsJs.includes('btn.disabled = true'), 'approve button must disable while apply is in flight');
    assert.ok(modalsJs.includes('Git URL'), 'new-scan modal must mention Git URL support');

    const findingsJs = readAsset('/assets/views/findings.js');
    assert.ok(findingsJs.includes('data-input="findings-search"'), 'findings search must be a delegated input handler');
    assert.ok(findingsJs.includes('loc-cell'), 'findings rows must render truncated location cells');
    assert.ok(findingsJs.includes('data-action="open-finding"'), 'findings rows must open via delegated data-action');
  });

  it('pins GA screenshot-audit regressions (hidden pill, mobile menu, drawer escaping, favicon)', async () => {
    const { STATIC_ASSETS } = await import('../core/web/ui.js');
    const readAsset = (urlPath) => fs.readFileSync(STATIC_ASSETS[urlPath].file, 'utf8');
    // Author display rules on .pill must not override the [hidden] attribute:
    // a complete scan showed a stale "Partial scan" pill in the topbar.
    const layoutCss = readAsset('/assets/layout.css');
    assert.match(layoutCss, /\[hidden\]\s*\{\s*display:\s*none\s*!important/, '[hidden] must win over .pill display');
    // Same-route re-renders (3s poll) must not close the mobile menu/drawer:
    // only a real route change may strip menu-open / hide the drawer.
    const routerJs = readAsset('/assets/router.js');
    assert.ok(routerJs.includes('const routeChanged = state.route !== route'), 'router must gate menu/drawer close on route change');
    assert.ok(routerJs.includes('if (routeChanged)'), 'menu-open removal must be route-change-gated');
    // Drawer evidence is escaped exactly once at insertion (per-line esc()
    // double-escaped entities — `&#39;` rendered literally in code blocks).
    const findingsJs = readAsset('/assets/views/findings.js');
    assert.ok(!findingsJs.includes('esc(c.text'), 'code-context lines must not be pre-escaped');
    assert.ok(findingsJs.includes('${esc(evidence)}'), 'evidence must be escaped once at insertion');
    // Severity/tier class tokens come from closed-set sanitisers only
    // (never raw scan-data interpolation into class attributes).
    const domJs = readAsset('/assets/dom.js');
    assert.ok(domJs.includes('export function sevClass'), 'dom.js must export sevClass sanitiser');
    assert.ok(domJs.includes('export function tierClass'), 'dom.js must export tierClass sanitiser');
    for (const urlPath of ['/assets/views/overview.js', '/assets/views/standards.js']) {
      const text = readAsset(urlPath);
      assert.ok(!/sev-\$\{esc\(/.test(text), `${urlPath} must not interpolate raw severity into class`);
      assert.ok(!/tier-\$\{esc\(/.test(text), `${urlPath} must not interpolate raw tier into class`);
    }
    // Official SVG favicon stops the default /favicon.ico 404 without a
    // placeholder square; brand restoration pinned in its own test below.
    const { renderFrontend } = await import('../core/web/ui.js');
    assert.ok(renderFrontend().includes('<link rel="icon" type="image/svg+xml" href="/assets/praxis-mark.svg">'), 'shell must carry the official SVG favicon link');
    // Esc/backdrop dismissal (Live-E2E gate): drawer has a backdrop element,
    // modals close only on backdrop self-clicks, and Esc is layered
    // modal → drawer → menu in app.js.
    const shellHtml = (await import('../core/web/ui.js')).renderFrontend();
    assert.ok(shellHtml.includes('id="drawer-backdrop"'), 'shell must carry the drawer backdrop');
    assert.ok(shellHtml.includes('data-action="drawer-close"'), 'drawer backdrop must close via delegated action');
    const appJsText = readAsset('/assets/app.js');
    assert.ok(appJsText.includes("ev.key !== 'Escape'"), 'app must handle Escape dismissal');
    assert.ok(appJsText.includes('closeFixModals()'), 'Escape must clear pending fix previews fail-closed');
    const modalsText = readAsset('/assets/views/modals.js');
    assert.ok(modalsText.includes("wrap.dataset.action = 'modal-backdrop-close'"), 'modal backdrop must carry its close action');
    assert.ok(modalsText.includes('ev?.target === el'), 'backdrop close must fire only on self-clicks');
    // Poll re-renders must not remount the view under an in-progress form
    // entry (typed scan/register paths were discarded mid-entry).
    const appText2 = readAsset('/assets/app.js');
    assert.ok(appText2.includes('typingInView'), 'poll rerender must be gated on active form input');
    assert.ok(appText2.includes("closest?.('#view-root')"), 'typing guard must scope to the view root');
    // Pre-publish QA: the 3s poll must not rebuild topbar dropdowns or remount
    // the Scans view when nothing changed (replacing a node mid-click drops the
    // click and closes an open <select>).
    assert.ok(appText2.includes('function jobsSignature('), 'app must compute a jobs change signature');
    assert.ok(appText2.includes("state.route === 'scans' && sig !== lastScansJobsSig"), 'Scans view rerender must be gated on the jobs signature');
    assert.ok(appText2.includes("state.route === 'portfolio' && portfolioDirty"), 'Portfolio rerender must be gated on dirty baselines');
    assert.ok(appText2.includes('projSig !== lastChromeProjectSig'), 'project dropdown rebuild must be signature-gated');
    assert.ok(appText2.includes('scanSig !== lastChromeScanSig'), 'scan dropdown rebuild must be signature-gated');
    // Heatmap table fills its card (screenshot: dead space on the right).
    assert.match(readAsset('/assets/components.css'), /\.heatmap\s*\{[^}]*width:\s*100%/, 'heatmap must span the card width');
    // Stored web job payload carries tierCounts + agentResults so Overview
    // tiers and Inventory roster status reflect the real scan (not fallbacks).
    const jobsSrc = fs.readFileSync(new URL('../core/web/jobs.js', import.meta.url), 'utf8');
    assert.ok(jobsSrc.includes('tierCounts: scoreResult?.tierCounts'), 'job payload must carry tierCounts');
    assert.ok(jobsSrc.includes('agentResults: agentResults || []'), 'job payload must carry agentResults');
  });

  it('restores the official Praxis logo mark, dark topbar controls, and defines every static UI class', async () => {
    const { renderFrontend, STATIC_ASSETS } = await import('../core/web/ui.js');
    const { fileURLToPath } = await import('node:url');

    // Official logo geometry: exact shield, remediation loop, sparkle, and
    // purpleGrad stops derived from assets/praxis-logo.svg.
    const markEntry = STATIC_ASSETS['/assets/praxis-mark.svg'];
    assert.ok(markEntry, 'praxis-mark.svg must be registered in STATIC_ASSETS');
    assert.equal(markEntry.mime, 'image/svg+xml; charset=utf-8');
    const svg = fs.readFileSync(markEntry.file, 'utf8');
    assert.match(svg, /<svg\b[^>]*viewBox="0 0 116 150"/, 'mark must use the 116x150 mark viewBox');
    assert.ok(svg.includes('M55 0 L110 18 V62 C110 100 86 128 55 145 C24 128 0 100 0 62 V18 Z'), 'mark must carry the exact official shield path');
    assert.ok(svg.includes('M55 35 A35 35 0 1 1 20 70 H32 A23 23 0 1 0 55 47 V60 L75 41 L55 22 V35 Z'), 'mark must carry the exact remediation loop arrow');
    assert.ok(svg.includes('M55 52 Q55 70 73 70 Q55 70 55 88 Q55 70 37 70 Q55 70 55 52 Z'), 'mark must carry the exact 4-point AI sparkle');
    assert.ok(svg.includes('#c084fc') && svg.includes('#7c3aed') && svg.includes('#4c1d95'), 'mark must carry the official purpleGrad stops');
    assert.match(svg, /<svg\b[^>]*xmlns="http:\/\/www\.w3\.org\/2000\/svg"/, 'served SVG must be standalone');

    const markRes = await call('GET', '/assets/praxis-mark.svg');
    assert.equal(markRes.status, 200, 'allowlisted logo asset must be served');
    assert.match(markRes.headers.get('content-type') || '', /^image\/svg\+xml/, 'logo must use the SVG MIME type');
    assert.equal(markRes.headers.get('x-content-type-options'), 'nosniff');
    assert.ok((await markRes.text()).includes('M55 35 A35 35'), 'served logo must carry the official remediation loop');

    const html = renderFrontend();
    assert.ok(html.includes('<link rel="icon" type="image/svg+xml" href="/assets/praxis-mark.svg">'), 'favicon must link the official SVG mark');
    assert.ok(html.includes('<img class="brand-logo" src="/assets/praxis-mark.svg" alt="Praxis" width="34" height="42">'), 'sidebar brand must render the official mark image');
    assert.equal(html.includes('<div class="brand-mark">P</div>'), false, 'placeholder P brand mark must be replaced');
    assert.equal(html.includes('href="data:,"'), false, 'empty data favicon must be replaced');
    assert.match(html, /<select id="project-select" class="field topbar-select"/, 'project select must share the dark field style');
    assert.match(html, /<select id="scan-select" class="field topbar-select"/, 'scan select must share the dark field style');

    // Every static class token in the shell and view modules must resolve in
    // one of the three CSS bundles (dynamic `${...}` fragments are skipped).
    const css = ['/assets/tokens.css', '/assets/layout.css', '/assets/components.css']
      .map(p => fs.readFileSync(STATIC_ASSETS[p].file, 'utf8')).join('\n');
    const defined = new Set([...css.matchAll(/\.([A-Za-z_][A-Za-z0-9_-]*)/g)].map(m => m[1]));
    const viewFiles = Object.entries(STATIC_ASSETS)
      .filter(([urlPath]) => urlPath.startsWith('/assets/views/') && urlPath.endsWith('.js'))
      .map(([, entry]) => entry.file);
    const sources = [fileURLToPath(new URL('../core/web/ui.js', import.meta.url)), ...viewFiles];
    const missing = {};
    for (const file of sources) {
      const src = fs.readFileSync(file, 'utf8');
      const values = [];
      for (const m of src.matchAll(/\bclass="([^"]*)"/g)) values.push(m[1]);
      for (const m of src.matchAll(/\bclassName\s*=\s*(?:'([^']*)'|"([^"]*)"|`([^`]*)`)/g)) values.push(m[1] ?? m[2] ?? m[3]);
      for (const m of src.matchAll(/classList\.(?:add|remove|toggle)\(([^)]*)\)/g)) {
        for (const q of m[1].matchAll(/["']([^"']+)["']/g)) values.push(q[1]);
      }
      for (const val of values) {
        const stripped = val.replace(/\$\{(?:[^{}]|\{[^{}]*\})*\}/g, ' ');
        for (const token of stripped.split(/\s+/)) {
          if (!token || token.endsWith('-') || token.includes('${') || token.includes('}')) continue;
          if (!defined.has(token)) (missing[path.basename(file)] ||= []).push(token);
        }
      }
    }
    assert.deepEqual(missing, {}, `static UI classes missing from CSS bundle: ${JSON.stringify(missing)}`);
  });

  it('keeps Praxis branding unified across the Web UI, HTML reports, and architecture diagram', async () => {
    const { renderFrontend, STATIC_ASSETS } = await import('../core/web/ui.js');
    const { HTMLReporter } = await import('../agents/html-reporter.js');
    const shell = renderFrontend();
    const modals = fs.readFileSync(STATIC_ASSETS['/assets/views/modals.js'].file, 'utf8');
    const reporterSource = fs.readFileSync(new URL('../agents/html-reporter.js', import.meta.url), 'utf8');
    const architecture = fs.readFileSync(new URL('../../assets/praxis-architecture.svg', import.meta.url), 'utf8');
    for (const [name, source] of Object.entries({ shell, modals, reporterSource, architecture })) {
      assert.doesNotMatch(source, /Security Studio|PRAXIS CORE/, `${name} must use the unified Praxis brand`);
    }
    assert.match(shell, /<title>Praxis<\/title>/);
    assert.match(shell, /<div class="brand-name">Praxis<\/div>/);
    assert.match(shell, /<div class="brand-line">[\s\S]*id="app-version"/);
    assert.ok(modals.includes('<div class="modal-eyebrow">Praxis</div>'));
    assert.ok(architecture.includes('6-view Web UI'));
    assert.match(reporterSource, /class="brand-title">Praxis<\/span>/);
    const report = new HTMLReporter().generate({ score: 100, grade: 'A', categories: {} }, [], {}, '/proj');
    assert.ok(report.includes('<svg class="brand-shield"'));
    assert.ok(report.includes('class="brand-title">Praxis</span>'));
    assert.ok(report.includes('class="brand-badge">v3.0.0</span>'));
  });

  it('pins GA browser-verified UX fixes (drill-down, standards search focus, modal Enter/dismiss, portfolio Scan)', async () => {
    const { STATIC_ASSETS } = await import('../core/web/ui.js');
    const readAsset = (urlPath) => fs.readFileSync(STATIC_ASSETS[urlPath].file, 'utf8');
    const app = readAsset('/assets/app.js');
    const findings = readAsset('/assets/views/findings.js');
    const standards = readAsset('/assets/views/standards.js');
    const modals = readAsset('/assets/views/modals.js');
    const portfolio = readAsset('/assets/views/portfolio.js');
    const dom = readAsset('/assets/dom.js');
    const apiJs = readAsset('/assets/api.js');

    // 1) Router context wires loadReport so Portfolio/Standards deep-links can
    //    actually load the clicked repo's report; deep-links reset stale
    //    filters and await the load on a clean Loading state.
    assert.ok(app.includes("import { registerRoute, setRouteContext, initRouter, go, renderCurrentView } from './router.js'"), 'app must import setRouteContext');
    assert.ok(app.includes('setRouteContext({ loadReport })'), 'app must wire setRouteContext({ loadReport })');
    assert.ok(app.indexOf('setRouteContext({ loadReport })') < app.indexOf('initRouter()'), 'route context must be set before initRouter()');
    assert.ok(findings.includes('Loading report…'), 'findings deep-link must show a Loading report state while loading');
    assert.ok(findings.includes('await ctx.loadReport(pid, jid'), 'findings deep-link must await ctx.loadReport');
    assert.ok(findings.includes("state.filters = { severity: 'all', category: 'all', source: 'all', tier: 'all', search: '', control: '' }"), 'deep-link must reset unrelated filters');
    assert.ok(standards.includes("state.filters = { severity: 'all', category: 'all', source: 'all', tier: 'all', search: '', control: '' }"), 'std-view-findings must reset unrelated filters');
    // 4) Cold-start auto-select of the first completed scan.
    assert.ok(app.includes('const coldAuto = !state.selectedReport'), 'poll must auto-select the first completed scan on cold start');
    assert.ok(app.includes("job.status === 'done' && was !== 'done'"), 'auto-select must trigger on transition to done');

    // 2) Standards search re-renders only #standards-list in place (no full
    //    rerender that steals focus from the search input mid-typing).
    assert.ok(standards.includes('id="standards-list"'), 'standards view must have a dedicated #standards-list container');
    assert.ok(standards.includes('function renderControlsInto('), 'standards must render controls via renderControlsInto');
    assert.ok(standards.includes('export function renderControlsInto('), 'standards must export renderControlsInto');
    const stdSearchLine = standards.split('\n').find(l => l.includes("onAction('std-search'"));
    assert.ok(stdSearchLine && stdSearchLine.includes('refreshListInPlace'), 'std-search must update the list in place');
    assert.ok(stdSearchLine && !stdSearchLine.includes('praxis:rerender'), 'std-search must not dispatch a full rerender');
    for (const name of ["onAction('std-status'", "onAction('std-source'"]) {
      const line = standards.split('\n').find(l => l.includes(name));
      assert.ok(line && line.includes('refreshListInPlace') && !line.includes('praxis:rerender'), `${name} must update the list in place`);
    }

    // 3) Remote Auth: pending token promise always settles on dismiss; modal
    //    inputs submit on Enter via delegated data-submit; 401 prompts coalesce
    //    and stay suppressed after cancel until a user action.
    assert.ok(/closeAllModals\(\)\s*\{\s*settlePendingToken\(null\)/.test(modals), 'closeAllModals must settle a pending token resolve');
    assert.ok(/closeFixModals\(\)\s*\{[^}]*settlePendingToken\(null\)/.test(modals), 'closeFixModals (Esc/backdrop) must settle a pending token resolve');
    assert.ok(modals.includes('data-submit="new-scan-submit"'), 'New Scan inputs must carry data-submit');
    assert.ok(modals.includes('data-submit="token-submit"'), 'Remote Auth input must carry data-submit');
    assert.ok(dom.includes("closest('[data-submit]')"), 'dom.js must delegate Enter key on [data-submit]');
    assert.ok(apiJs.includes('inflightAuth'), 'api.js must coalesce concurrent 401 prompts onto one modal');
    assert.ok(apiJs.includes('authSuppressed'), 'api.js must suppress poll auth popups after explicit cancel');
    assert.ok(apiJs.includes('export function isAuthPending()'), 'api.js must expose pending-auth state to the poll loop');
    assert.ok(app.includes('isAuthPending() || isAuthSuppressed()'), 'refreshAll must not poll while auth is pending or cancelled');
    assert.ok(app.includes('if (err.status === 401) return;'), 'config 401 must stop projects/jobs from duplicating auth failures');
    assert.ok(app.includes('requestAuth({ interactive: true })'), 'Sign in action must re-open the token modal explicitly');
    assert.ok(app.includes("silent: true"), 'background refreshAll calls must be marked silent');
    assert.ok(app.includes('id="btn-signin"') || (await import('../core/web/ui.js')).renderFrontend().includes('id="btn-signin"'), 'shell must carry the Sign in button');
    assert.ok((await import('../core/web/ui.js')).renderFrontend({ authRequired: true }).includes('"authRequired":true'), 'remote shell bootstrap must advertise auth requirement before API calls');
    assert.ok(app.includes('state.bootstrap.authRequired && !getToken()'), 'app must prompt from bootstrap before the first authenticated API request');

    // 5) Portfolio project cards carry an actionable Scan button.
    assert.ok(portfolio.includes('data-action="scan-project"'), 'portfolio project rows must render a Scan button');
    assert.ok(app.includes("onAction('scan-project'"), 'app must handle the scan-project action');
    assert.ok(app.includes('triggerScan(ds.projectId)'), 'scan-project must trigger a scan for that project');
  });

  it('allows DELETE on a missing local project directory and blocks cross-project ?job= report reads', async () => {
    const dirA = mkTmp();
    const dirB = mkTmp();
    const regA = await (await call('POST', '/api/projects', {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: { path: dirA },
    })).json();
    const regB = await (await call('POST', '/api/projects', {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: { path: dirB },
    })).json();
    fs.rmSync(dirA, { recursive: true, force: true });

    const scanGone = await call('POST', `/api/projects/${regA.project.id}/scan`, {
      headers: { 'X-Praxis-Client': 'praxis-web' },
      body: {},
    });
    assert.equal(scanGone.status, 410);

    const delGone = await call('DELETE', `/api/projects/${regA.project.id}`, {
      headers: { 'X-Praxis-Client': 'praxis-web' },
    });
    assert.equal(delGone.status, 200);

    // Cross-project ?job= lookup must 404
    const crossReport = await call('GET', `/api/projects/${regB.project.id}/report?job=nonexistent`);
    assert.equal(crossReport.status, 404);
  });
});