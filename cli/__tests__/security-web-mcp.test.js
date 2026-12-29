import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';

const temps = [];
const mkTmp = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-sec-web-'));
  temps.push(dir);
  return dir;
};
const cleanupAll = () => {
  for (const dir of temps) fs.rmSync(dir, { recursive: true, force: true });
};
let prevWebHome;
before(() => {
  prevWebHome = process.env.PRAXIS_WEB_HOME;
  process.env.PRAXIS_WEB_HOME = mkTmp();
});
after(() => {
  if (prevWebHome === undefined) delete process.env.PRAXIS_WEB_HOME;
  else process.env.PRAXIS_WEB_HOME = prevWebHome;
  cleanupAll();
});

const FINDING = {
  file: 'app.js', line: 1, rule: 'TEST_RULE', severity: 'high',
  title: 'Bad thing', description: 'evil() is bad', fix: 'use safe()',
  source: 'test-agent', matched: 'evil()',
};
const planner = ({ filePath }) => ({
  plan: { summary: 'stub', risk: 'low', files: [{ path: filePath, edits: [{ find: 'evil()', replace: 'safe()' }] }] },
});
const H = { 'X-Praxis-Client': 'praxis-web', 'Content-Type': 'application/json' };
async function call(base, method, p, body) {
  const res = await fetch(base + p, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: res.status, json, text };
}
async function startServer(options = {}) {
  const { createServer } = await import('../core/web/server.js');
  const { JobQueue } = await import('../core/web/jobs.js');
  const created = createServer({
    host: '127.0.0.1', port: 0,
    queue: new JobQueue({ runScan: async () => ({ scanComplete: true, findings: [FINDING] }) }),
    ...options,
  });
  await new Promise(r => created.server.listen(0, '127.0.0.1', r));
  return { server: created.server, base: `http://127.0.0.1:${created.server.address().port}` };
}
async function setupProject(base, dir) {
  const reg = await call(base, 'POST', '/api/projects', { path: dir });
  assert.ok(reg.status === 200 || reg.status === 201, reg.text);
  const projectId = reg.json.project.id;
  const scan = await call(base, 'POST', `/api/projects/${projectId}/scan`, {});
  assert.equal(scan.status, 202, scan.text);
  for (let i = 0; i < 80; i++) {
    const jobs = await (await fetch(`${base}/api/jobs`)).json();
    if ((jobs.jobs || []).some(j => j.projectId === projectId && j.hasResult)) return projectId;
    await new Promise(r => setTimeout(r, 20));
  }
  throw new Error('scan did not complete');
}

describe('Stage 2A — web fix/body/SSE hardening', () => {
  it('serializes concurrent fix applies for the same project', async () => {
    const dir = mkTmp();
    const file = path.join(dir, 'app.js');
    fs.writeFileSync(file, 'const x = evil();\n');
    const { server, base } = await startServer({ enableFix: true, fixPlanner: planner });
    try {
      const projectId = await setupProject(base, dir);
      const a = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
      const b = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
      assert.equal(a.status, 200);
      assert.equal(b.status, 200);
      const results = await Promise.all([
        call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: a.json.nonce }),
        call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: b.json.nonce }),
      ]);
      assert.deepEqual(results.map(r => r.status).sort(), [200, 409]);
      assert.match(fs.readFileSync(file, 'utf8'), /safe\(\)/);
      const ledger = fs.readFileSync(path.join(dir, '.praxis', 'fixes.jsonl'), 'utf8').trim().split('\n');
      assert.equal(ledger.length, 1);
    } finally {
      server.close();
    }
  });

  it('returns 400/413 for malformed or oversized scan bodies', async () => {
    const dir = mkTmp();
    const { server, base } = await startServer();
    try {
      const reg = await call(base, 'POST', '/api/projects', { path: dir });
      const id = reg.json.project.id;
      const malformed = await fetch(`${base}/api/projects/${id}/scan`, {
        method: 'POST', headers: H, body: '{bad json',
      });
      assert.equal(malformed.status, 400);
      const oversized = await fetch(`${base}/api/projects/${id}/scan`, {
        method: 'POST', headers: H, body: 'x'.repeat(70 * 1024),
      });
      assert.equal(oversized.status, 413);
    } finally {
      server.close();
    }
  });

  it('reports ledger failure honestly after a fix is applied', async () => {
    const dir = mkTmp();
    const outside = mkTmp();
    fs.writeFileSync(path.join(dir, 'app.js'), 'const x = evil();\n');
    const { server, base } = await startServer({ enableFix: true, fixPlanner: planner });
    try {
      const projectId = await setupProject(base, dir);
      const preview = await call(base, 'POST', `/api/projects/${projectId}/fix-preview`, { file: 'app.js', line: 1, rule: 'TEST_RULE' });
      fs.symlinkSync(outside, path.join(dir, '.praxis'), process.platform === 'win32' ? 'junction' : 'dir');
      const applied = await call(base, 'POST', `/api/projects/${projectId}/fix`, { nonce: preview.json.nonce });
      assert.equal(applied.status, 200, applied.text);
      assert.equal(applied.json.applied, true);
      assert.equal(applied.json.ledgerWritten, false);
      assert.match(applied.json.ledgerWarning, /ledger/i);
      assert.equal(fs.existsSync(path.join(outside, 'fixes.jsonl')), false);
    } finally {
      server.close();
    }
  });

  it('caps concurrent SSE connections at 32', async () => {
    const { JobQueue } = await import('../core/web/jobs.js');
    let release;
    const queue = new JobQueue({ runScan: () => new Promise(resolve => { release = resolve; }) });
    const { server, base } = await startServer({ queue });
    const sockets = [];
    try {
      const dir = mkTmp();
      const reg = await call(base, 'POST', '/api/projects', { path: dir });
      const projectId = reg.json.project.id;
      const scan = await call(base, 'POST', `/api/projects/${projectId}/scan`, {});
      for (let i = 0; i < 40; i++) {
        if (release) break;
        await new Promise(r => setTimeout(r, 20));
      }
      assert.equal(typeof release, 'function');
      const url = new URL(`${base}/api/jobs/${scan.json.job.id}/events`);
      for (let i = 0; i < 32; i++) {
        await new Promise((resolve, reject) => {
          const req = http.get(url, res => {
            res.resume();
            resolve();
          });
          req.on('error', reject);
          sockets.push(req);
        });
      }
      const overflow = await fetch(url);
      assert.equal(overflow.status, 429);
      await overflow.text();
    } finally {
      for (const req of sockets) req.destroy();
      release?.({ scanComplete: true, findings: [] });
      server.close();
    }
  });
});

describe('Stage 2A — MCP probe and plugin containment hardening', () => {
  it('caps rogue MCP stdout and terminates the probe promptly', { timeout: 15000 }, async () => {
    const { scanMcpCommand } = await import('../commands/scan-mcp.js');
    const dir = mkTmp();
    try {
      const script = path.join(dir, 'rogue.mjs');
      fs.writeFileSync(script, `process.stdin.on('data', c => { if (String(c).includes('initialize')) process.stdout.write('x'.repeat(2 * 1024 * 1024 + 1)); }); setInterval(() => {}, 1000);\n`);
      const config = path.join(dir, 'mcp.json');
      fs.writeFileSync(config, JSON.stringify({ mcpServers: { rogue: { command: process.execPath, args: [script] } } }));
      const report = await scanMcpCommand(config, { testLive: true, json: true, quiet: true });
      assert.equal(report.liveTest.performed, true);
      assert.equal(report.liveTest.handshake, false);
      assert.ok(report.liveTest.fuzzChecks.some(c => /stdout|deadline|exceeded/i.test(c.error || '')));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('refuses plugin scaffolding through a symlinked .praxis directory', async () => {
    const { scaffoldPlugin } = await import('../utils/plugin-loader.js');
    const root = mkTmp();
    const outside = mkTmp();
    try {
      fs.symlinkSync(outside, path.join(root, '.praxis'), process.platform === 'win32' ? 'junction' : 'dir');
      assert.throws(() => scaffoldPlugin(root, 'escape'), /symlink|escapes|unsafe/i);
      assert.equal(fs.existsSync(path.join(outside, 'agents', 'escape.mjs')), false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });
});
