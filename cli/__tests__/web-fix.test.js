/**
 * Web-UI fix approval (FEAT-01) — loopback-only, nonce-gated applies.
 *
 * Pins the security contract from docs/design/WEB-UI.md §2.1 as behavior:
 * fix endpoints exist only behind --enable-fix, binds refuse non-loopback,
 * previews are bound to server-side findings + file hash, and single-use
 * nonces reject missing/replayed/expired/stale applies. A stub planner is
 * injected; production uses the CLI fix planner.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_ENTRY = path.resolve(__dirname, '..', 'bin', 'praxis.js');

const temps = [];
const mkTmp = () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-webfix-'));
  temps.push(d);
  return d;
};

let prevWebHome;
before(() => {
  prevWebHome = process.env.PRAXIS_WEB_HOME;
  process.env.PRAXIS_WEB_HOME = mkTmp();
});
after(() => {
  if (prevWebHome === undefined) delete process.env.PRAXIS_WEB_HOME;
  else process.env.PRAXIS_WEB_HOME = prevWebHome;
  for (const d of temps) fs.rmSync(d, { recursive: true, force: true });
});

const { createServer, isStrictLoopback } = await import('../core/web/server.js');
const { JobQueue } = await import('../core/web/jobs.js');

const FINDING = {
  file: 'app.js', line: 1, rule: 'TEST_RULE', severity: 'high',
  title: 'Bad thing', description: 'evil() is bad', fix: 'use safe()',
  source: 'test-agent', matched: 'evil()',
};

function stubPlanner({ filePath }) {
  return {
    plan: {
      summary: 'stub fix',
      risk: 'low',
      files: [{ path: filePath, edits: [{ find: 'evil()', replace: 'safe()', reason: 'test' }] }],
    },
  };
}

async function startServer(options) {
  const created = createServer({
    host: '127.0.0.1',
    port: 0,
    queue: new JobQueue({ runScan: async () => ({ scanComplete: true, findings: [FINDING] }) }),
    ...options,
  });
  const server = created.server;
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

const H = { 'X-Praxis-Client': 'praxis-web', 'Content-Type': 'application/json' };
async function call(base, method, p, body) {
  const res = await fetch(base + p, { method, headers: H, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: res.status, json, text };
}

async function setupProject(base, dir) {
  const reg = await call(base, 'POST', '/api/projects', { path: dir });
  assert.ok(reg.status === 200 || reg.status === 201, `register failed: ${reg.status} ${reg.text}`);
  const projectId = reg.json.project.id;
  const scan = await call(base, 'POST', `/api/projects/${projectId}/scan`, {});
  assert.equal(scan.status, 202, `scan enqueue failed: ${scan.text}`);
  // Stub scanner completes immediately; poll briefly for the result.
  for (let i = 0; i < 40; i++) {
    const jobsRes = await fetch(`${base}/api/jobs`);
    const jobs = await jobsRes.json();
    if ((jobs.jobs || []).some(j => j.projectId === projectId && j.hasResult)) break;
    await new Promise(r => setTimeout(r, 25));
  }
  return projectId;
}

describe('web fix approval (FEAT-01)', () => {
  let server;
  let base;
  let projectDir;
  let appFile;
  let projectId;

  before(async () => {
    projectDir = mkTmp();
    appFile = path.join(projectDir, 'app.js');
    fs.writeFileSync(appFile, 'const x = evil();\n');
    ({ server, base } = await startServer({ enableFix: true, fixPlanner: stubPlanner }));
    projectId = await setupProject(base, projectDir);
  });

  after(() => server?.close());

  it('advertises enableFix in config only when enabled', async () => {
    const cfg = await call(base, 'GET', '/api/config');
    assert.equal(cfg.json.enableFix, true);
  });

  it('preview issues a nonce + diff and writes nothing', async () => {
    const res = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
    assert.equal(res.status, 200, res.text);
    assert.ok(res.json.nonce, 'nonce issued');
    assert.equal(res.json.files[0].edits[0].replace, 'safe()');
    assert.match(fs.readFileSync(appFile, 'utf8'), /evil\(\)/, 'preview must not modify the file');
  });

  it('apply with the nonce patches the file and writes the undo ledger', async () => {
    const preview = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
    const applied = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: preview.json.nonce });
    assert.equal(applied.status, 200, applied.text);
    assert.equal(applied.json.applied, true);
    assert.match(fs.readFileSync(appFile, 'utf8'), /safe\(\)/);
    const ledger = path.join(projectDir, '.praxis', 'fixes.jsonl');
    assert.ok(fs.existsSync(ledger), 'fixes.jsonl ledger must exist after web apply');
    const entry = JSON.parse(fs.readFileSync(ledger, 'utf8').trim());
    assert.equal(entry.source, 'web');
    assert.ok(Array.isArray(entry.plan?.files));

    // Replay of the consumed nonce must be rejected.
    const replay = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: preview.json.nonce });
    assert.equal(replay.status, 403);
  });

  it('rejects missing and unknown nonces', async () => {
    const missing = await call(base, 'POST', `/api/projects/${projectId}/fix`, {});
    assert.equal(missing.status, 403);
    const unknown = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: 'nope' });
    assert.equal(unknown.status, 403);
  });

  it('rejects a stale preview when the file changed after preview', async () => {
    // Restore the vulnerable line so there is something to preview against.
    fs.writeFileSync(appFile, 'const x = evil();\n');
    const preview = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
    assert.equal(preview.status, 200, preview.text);
    fs.writeFileSync(appFile, 'const x = evil(); // edited after preview\n');
    const applied = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: preview.json.nonce });
    assert.equal(applied.status, 409);
    assert.match(applied.json.error, /changed since preview/);
  });

  it('rejects a nonce presented against a different project', async () => {
    const otherDir = mkTmp();
    fs.writeFileSync(path.join(otherDir, 'app.js'), 'const x = evil();\n');
    const otherId = await setupProject(base, otherDir);
    // Restore target line in main project (earlier tests mutated it).
    fs.writeFileSync(appFile, 'const x = evil();\n');
    const preview = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
    assert.equal(preview.status, 200, preview.text);
    const cross = await call(base, 'POST', `/api/projects/${otherId}/fix`, { nonce: preview.json.nonce });
    assert.equal(cross.status, 403);
    assert.match(cross.json.error, /different project/);
  });

  it('404s previews for findings absent from the stored report, and 403s escapes', async () => {
    const ghost = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 99, rule: 'TEST_RULE' });
    assert.equal(ghost.status, 404);
    const escape = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: '../outside.js', line: 1, rule: 'TEST_RULE' });
    assert.equal(escape.status, 403);
  });
});

describe('web fix approval — disabled by default and expiry', () => {
  it('fix endpoints are 404 without --enable-fix', async () => {
    const { server, base } = await startServer({});
    try {
      const dir = mkTmp();
      const projectId = await setupProject(base, dir).catch(() => null);
      const preview = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
      assert.equal(preview.status, 404);
      const fix = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: 'x' });
      assert.equal(fix.status, 404);
      const cfg = await call(base, 'GET', '/api/config');
      assert.equal(cfg.json.enableFix, false);
    } finally {
      server.close();
    }
  });

  it('expired nonces are rejected', async () => {
    const { server, base } = await startServer({ enableFix: true, fixPlanner: stubPlanner, fixNonceTtlMs: 1 });
    try {
      const dir = mkTmp();
      fs.writeFileSync(path.join(dir, 'app.js'), 'const x = evil();\n');
      const projectId = await setupProject(base, dir);
      const preview = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
      assert.equal(preview.status, 200, preview.text);
      await new Promise(r => setTimeout(r, 25));
      const applied = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: preview.json.nonce });
      assert.equal(applied.status, 403);
      assert.match(applied.json.error, /expired/);
    } finally {
      server.close();
    }
  });
});

// =============================================================================
// FEAT-05 — multi-repo portfolio aggregation
// =============================================================================

describe('web portfolio (FEAT-05)', async () => {
  const { buildPortfolio } = await import('../core/web/portfolio.js');
  const NOW = Date.parse('2026-12-12T00:00:00Z');
  const mkFinding = (category, severity, source) => ({ category, severity, source, file: 'x.js', line: 1, rule: 'R' });

  it('buildPortfolio aggregates fresh/stale/missing projects honestly', () => {
    const projects = [
      { id: 'p1', name: 'Fresh', kind: 'local', present: true },
      { id: 'p2', name: 'Stale', kind: 'local', present: true },
      { id: 'p3', name: 'Never', kind: 'local', present: true },
    ];
    const reports = {
      p1: {
        report: {
          score: 80,
          findings: [
            mkFinding('llm', 'critical', 'ProberA'),
            mkFinding('llm', 'high', 'ProberA'),
            mkFinding('injection', 'high', 'InjectionTester'),
          ],
        },
        savedAt: new Date(NOW - 3600e3).toISOString(),
        jobId: 'job-1',
      },
      p2: {
        report: { score: 40, findings: [mkFinding('injection', 'critical', 'InjectionTester')] },
        savedAt: new Date(NOW - 30 * 24 * 3600e3).toISOString(),
        jobId: null,
      },
      p3: null,
    };
    const portfolio = buildPortfolio(projects, p => reports[p.id], { now: NOW });
    assert.equal(portfolio.totals.projects, 3);
    assert.equal(portfolio.totals.scanned, 2);
    assert.equal(portfolio.totals.stale, 1);
    assert.equal(portfolio.totals.findings, 4);
    assert.equal(portfolio.totals.critical, 2);
    assert.equal(portfolio.totals.avgScore, 60);
    const byId = Object.fromEntries(portfolio.projects.map(p => [p.id, p]));
    assert.equal(byId.p1.status, 'ok');
    assert.equal(byId.p2.status, 'stale');
    assert.equal(byId.p3.status, 'no-baseline');
    assert.equal(byId.p3.score, null);
    assert.deepEqual([...portfolio.heatmap.categories].sort(), ['injection', 'llm']);
    assert.equal(portfolio.heatmap.cells.p1.llm, 2);
    assert.equal(portfolio.heatmap.cells.p1.injection, 1);
    assert.equal(portfolio.heatmap.cells.p3.llm, 0);
    assert.equal(portfolio.heatmap.max, 2);
    assert.equal(byId.p1.bySource.ProberA, 2);
    assert.equal(byId.p1.jobId, 'job-1');
    assert.equal(byId.p2.jobId, null);
  });

  it('GET /api/portfolio merges memory jobs and disk baselines', async () => {
    const { server, base } = await startServer({});
    try {
      const scannedDir = mkTmp();
      const projectId = await setupProject(base, scannedDir);
      const diskDir = mkTmp();
      const diskOut = path.join(mkTmp(), 'reports');
      fs.mkdirSync(diskOut, { recursive: true });
      const old = new Date(Date.now() - 30 * 24 * 3600e3);
      const diskReport = path.join(diskOut, 'praxis-report.json');
      fs.writeFileSync(diskReport, JSON.stringify({
        score: 55,
        findings: [{ file: 'd.js', line: 3, rule: 'DISK_RULE', severity: 'medium', category: 'config', source: 'ConfigAuditor', title: 'disk finding' }],
      }));
      fs.utimesSync(diskReport, old, old);
      const diskReg = await call(base, 'POST', '/api/projects', { path: diskDir, outputDir: diskOut });
      assert.ok(diskReg.status === 200 || diskReg.status === 201, diskReg.text);
      const diskId = diskReg.json.project.id;
      const neverDir = mkTmp();
      const neverReg = await call(base, 'POST', '/api/projects', { path: neverDir });
      assert.ok(neverReg.status === 200 || neverReg.status === 201, neverReg.text);
      const neverId = neverReg.json.project.id;

      const res = await call(base, 'GET', '/api/portfolio');
      assert.equal(res.status, 200, res.text);
      const pf = res.json;
      const byId = Object.fromEntries(pf.projects.map(p => [p.id, p]));
      assert.equal(byId[projectId].status, 'ok');
      assert.equal(byId[projectId].findings, 1);
      assert.equal(byId[diskId].status, 'stale', 'disk report older than 7d must be flagged stale');
      assert.equal(byId[diskId].score, 55);
      assert.equal(byId[diskId].jobId, null);
      assert.equal(byId[neverId].status, 'no-baseline');
      assert.equal(pf.totals.scanned, 2);
      assert.equal(pf.totals.stale, 1);
      assert.ok(pf.heatmap.categories.includes('config'));
      assert.equal(pf.heatmap.cells[diskId].config, 1);

      // Corrupted on-disk report must degrade to no-baseline, never a 500.
      const corruptOut = path.join(mkTmp(), 'reports');
      fs.mkdirSync(corruptOut, { recursive: true });
      fs.writeFileSync(path.join(corruptOut, 'praxis-report.json'), '{not json!!');
      const corruptDir = mkTmp();
      const corruptReg = await call(base, 'POST', '/api/projects', { path: corruptDir, outputDir: corruptOut });
      assert.ok(corruptReg.status === 200 || corruptReg.status === 201, corruptReg.text);
      const corruptId = corruptReg.json.project.id;
      const pf2Res = await call(base, 'GET', '/api/portfolio');
      assert.equal(pf2Res.status, 200);
      const corruptRow = pf2Res.json.projects.find(p => p.id === corruptId);
      assert.equal(corruptRow.status, 'no-baseline');
    } finally {
      server.close();
    }
  });
});

describe('web fix approval — bind policy', () => {
  it('isStrictLoopback accepts only literal loopback binds', () => {
    for (const h of ['127.0.0.1', '127.0.0.5', '::1', 'localhost']) {
      assert.equal(isStrictLoopback(h), true, `${h} must be strict-loopback`);
    }
    for (const h of ['0.0.0.0', '192.168.1.5', '10.0.0.1', 'example.com', '']) {
      assert.equal(isStrictLoopback(h), false, `${h} must not be strict-loopback`);
    }
  });

  it('CLI refuses --enable-fix on a non-loopback bind before listening', () => {
    const res = spawnSync(process.execPath, [CLI_ENTRY, 'web', '--host', '0.0.0.0', '--enable-fix', '--port', '17399'], {
      encoding: 'utf8', timeout: 30000,
    });
    assert.equal(res.status, 1);
    assert.match((res.stdout || '') + (res.stderr || ''), /Refusing --enable-fix/);
  });
});
