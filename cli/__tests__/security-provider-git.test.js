import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-sec-provider-'));
const cleanup = dir => fs.rmSync(dir, { recursive: true, force: true });

describe('Stage 2A — LLM secret redaction and endpoint policy', () => {
  it('redacts secret matches before building classification prompts', async () => {
    const { createProvider } = await import('../providers/llm-provider.js');
    const provider = createProvider('openai', 'sk-real', { baseUrl: 'https://api.openai.com/v1/chat/completions' });
    const secret = 'sk-live-secret-123456789';
    const prompt = provider.buildClassificationPrompt([{
      file: 'a.js', line: 1, rule: 'OPENAI_API_KEY', severity: 'critical',
      title: 'key', description: 'hardcoded', matched: secret,
      codeContext: [{ text: `const key = '${secret}';`, highlight: true }],
    }]);
    assert.equal(prompt.includes(secret), false);
    assert.ok(prompt.includes('sk-***'));
  });

  it('sanitizes AI echoes when the raw matched value was already stripped', async () => {
    const { redactFinding } = await import('../core/output/redact.js');
    const secret = 'AKIAZXCVBNMASDFGHJKL';
    const out = redactFinding({
      category: 'secret', rule: 'AWS Access Key ID',
      aiReason: `mock echo ${secret}`,
      aiFix: `rotate ${secret}`,
    });
    assert.equal(out.aiReason.includes(secret), false);
    assert.equal(out.aiFix.includes(secret), false);
  });

  it('redacts AI echoes from audit JSON and remediation plans', async () => {
    const { _internals } = await import('../commands/audit.js');
    const secret = 'AKIAZXCVBNMASDFGHJKL';
    const finding = {
      file: 'app.js', line: 1, severity: 'critical', category: 'secret',
      rule: 'AWS Access Key ID', title: 'AWS Access Key ID',
      description: 'test', fix: 'rotate', aiClassification: 'REAL',
      aiReason: `echo ${secret}`, aiFix: `fix ${secret}`,
    };
    const plan = _internals.buildRemediationPlan([finding], [], process.cwd());
    assert.equal(JSON.stringify(plan).includes(secret), false);
    const scoreResult = {
      score: 0, scanComplete: true, scanErrors: [], scanWarnings: [],
      dependencyAudit: 'skipped', grade: { letter: 'A', label: 'test' },
      categories: {}, skippedAgents: [],
    };
    const report = JSON.parse(_internals.buildAuditJSONString(
      scoreResult, [finding], [], {}, [], plan, null, null, 1, process.cwd(), null,
    ));
    assert.equal(JSON.stringify(report).includes(secret), false);
  });

  it('sanitizes aiReason and aiFix echoes of raw secrets and PEM blocks', async () => {
    const { redactFinding } = await import('../core/output/redact.js');
    const secret = 'ghp_supersecret1234567890';
    const out = redactFinding({
      rule: 'GITHUB_TOKEN', category: 'secrets', matched: secret,
      aiReason: `The token ${secret} is live`,
      aiFix: 'Rotate it\n-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----',
    });
    assert.equal(out.aiReason.includes(secret), false);
    assert.ok(!out.aiFix.includes('BEGIN PRIVATE KEY'));
    assert.ok(out.aiFix.includes('[REDACTED]'));
  });

  it('refuses cleartext non-loopback endpoints unless explicitly allowed', async () => {
    const { createProvider } = await import('../providers/llm-provider.js');
    const old = process.env.PRAXIS_ALLOW_INSECURE_HTTP;
    try {
      delete process.env.PRAXIS_ALLOW_INSECURE_HTTP;
      assert.throws(() => createProvider('openai', 'k', { baseUrl: 'http://evil.example/v1' }), /Insecure HTTP/);
      assert.ok(createProvider('openai', 'k', { baseUrl: 'http://127.0.0.1:1234/v1' }));
      process.env.PRAXIS_ALLOW_INSECURE_HTTP = '1';
      assert.ok(createProvider('openai', 'k', { baseUrl: 'http://192.168.1.10/v1' }));
    } finally {
      if (old === undefined) delete process.env.PRAXIS_ALLOW_INSECURE_HTTP;
      else process.env.PRAXIS_ALLOW_INSECURE_HTTP = old;
    }
  });

  it('refuses cleartext non-loopback endpoints with a clean CLI error', () => {
    const dir = tmp();
    try {
      fs.writeFileSync(path.join(dir, 'app.js'), 'console.log("safe");\n');
      const cli = path.resolve('cli/bin/praxis.js');
      const res = spawnSync(process.execPath, [cli, 'scan', 'ai', dir, '--json', '--no-deps', '--ai-limit', '1', '--base-url', 'http://example.com/v1/chat/completions'], { encoding: 'utf8' });
      const out = `${res.stdout || ''}\n${res.stderr || ''}`;
      assert.equal(res.status, 1, out);
      assert.match(out, /Insecure HTTP LLM endpoint refused/);
      assert.doesNotMatch(out, /\n\s+at\s.*:\d+:\d+/, 'policy errors must not print a stack trace');
    } finally { cleanup(dir); }
  });

  it('disables redirects and sanitizes credential-bearing provider errors', async () => {
    const { createProvider } = await import('../providers/llm-provider.js');
    const provider = createProvider('openai', 'sk-real-key', { baseUrl: 'https://api.openai.com/v1/chat/completions' });
    const oldFetch = globalThis.fetch;
    let captured;
    try {
      globalThis.fetch = async (_url, options) => {
        captured = options;
        return { ok: true, json: async () => ({ choices: [{ message: { content: 'ok' } }] }) };
      };
      assert.equal(await provider.complete('sys', 'user'), 'ok');
      assert.equal(captured.redirect, 'error');

      globalThis.fetch = async () => ({
        ok: false,
        status: 401,
        text: async () => 'denied https://user:pass@evil.example/?access_token=TOPSECRET sk-real-key',
      });
      await assert.rejects(() => provider.complete('sys', 'user'), err => {
        assert.ok(!err.message.includes('pass'));
        assert.ok(!err.message.includes('TOPSECRET'));
        assert.ok(!err.message.includes('sk-real-key'));
        return true;
      });
    } finally {
      globalThis.fetch = oldFetch;
    }
  });
});

describe('Stage 2A — Git clone credential and temp-directory hardening', () => {
  it('redacts query/fragment credentials from display URLs', async () => {
    const { redactGitUrl } = await import('../core/git-clone.js');
    const redacted = redactGitUrl('https://host/org/repo.git?access_token=TOPSECRET#fragment');
    assert.equal(redacted.includes('TOPSECRET'), false);
    assert.equal(redacted.includes('fragment'), false);
  });

  it('keeps auth tokens out of clone argv and uses an ephemeral askpass helper', async () => {
    const { cloneGitRepo } = await import('../core/git-clone.js');
    const { resolveTrustedExecutable, _clearExecutableCache } = await import('../core/safe-exec.js');
    const root = tmp();
    const bin = path.join(root, 'bin');
    fs.mkdirSync(bin);
    const record = path.join(root, 'record.json');
    const script = path.join(root, 'fake-git.js');
    fs.writeFileSync(script, `const fs=require('fs');const args=process.argv.slice(2);if(args.includes('--version')){console.log('git version fake');process.exit(0);}fs.writeFileSync(process.env.PRAXIS_GIT_RECORD,JSON.stringify({args,askpass:process.env.GIT_ASKPASS||'',token:Boolean(process.env.PRAXIS_GIT_TOKEN)}));fs.mkdirSync(args[args.length-1],{recursive:true});process.exit(0);\n`);
    if (process.platform === 'win32') {
      fs.writeFileSync(path.join(bin, 'git.cmd'), `@"${process.execPath}" "${script}" %*\r\n`);
    } else {
      fs.writeFileSync(path.join(bin, 'git'), `#!/bin/sh\nexec "${process.execPath}" "${script}" "$@"\n`, { mode: 0o755 });
    }
    const oldPath = process.env.PATH;
    const oldRecord = process.env.PRAXIS_GIT_RECORD;
    let cloned = null;
    try {
      resolveTrustedExecutable('git');
      process.env.PATH = bin + path.delimiter + oldPath;
      process.env.PRAXIS_GIT_RECORD = record;
      _clearExecutableCache();
      cloned = cloneGitRepo('https://github.com/owner/repo.git', { gitToken: 'ghp_superSecretToken' });
      const info = JSON.parse(fs.readFileSync(record, 'utf8'));
      assert.equal(info.args.join(' ').includes('ghp_superSecretToken'), false);
      assert.equal(info.token, true);
      assert.ok(info.askpass);
      assert.equal(fs.existsSync(info.askpass), true);
      assert.equal(fs.existsSync(cloned.tempDir), true);
    } finally {
      cloned?.cleanup();
      process.env.PATH = oldPath;
      if (oldRecord === undefined) delete process.env.PRAXIS_GIT_RECORD;
      else process.env.PRAXIS_GIT_RECORD = oldRecord;
      _clearExecutableCache();
      cleanup(root);
    }
  });

  it('passes historical secret grep patterns through stdin, not argv', async () => {
    const { GitHistoryScanner } = await import('../agents/git-history-scanner.js');
    const { _clearExecutableCache } = await import('../core/safe-exec.js');
    const root = tmp();
    const bin = path.join(root, 'bin');
    fs.mkdirSync(bin);
    const record = path.join(root, 'record.json');
    const script = path.join(root, 'fake-git.js');
    fs.writeFileSync(script, `const fs=require('fs');let input='';process.stdin.on('data',c=>input+=c);process.stdin.on('end',()=>{fs.writeFileSync(process.env.PRAXIS_GIT_RECORD,JSON.stringify({args:process.argv.slice(2),stdin:input}));process.exit(1);});\n`);
    if (process.platform === 'win32') {
      fs.writeFileSync(path.join(bin, 'git.cmd'), `@"${process.execPath}" "${script}" %*\r\n`);
    } else {
      fs.writeFileSync(path.join(bin, 'git'), `#!/bin/sh\nexec "${process.execPath}" "${script}" "$@"\n`, { mode: 0o755 });
    }
    const oldPath = process.env.PATH;
    const oldRecord = process.env.PRAXIS_GIT_RECORD;
    try {
      process.env.PATH = bin + path.delimiter + oldPath;
      process.env.PRAXIS_GIT_RECORD = record;
      _clearExecutableCache();
      const scanner = new GitHistoryScanner();
      assert.equal(await scanner.existsInWorkingTree(root, 'TOPSECRET'), false);
      const info = JSON.parse(fs.readFileSync(record, 'utf8'));
      assert.equal(info.args.join(' ').includes('TOPSECRET'), false);
      assert.ok(info.stdin.includes('TOPSECRET'));
    } finally {
      process.env.PATH = oldPath;
      if (oldRecord === undefined) delete process.env.PRAXIS_GIT_RECORD;
      else process.env.PRAXIS_GIT_RECORD = oldRecord;
      _clearExecutableCache();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('creates private clone directories on POSIX', { skip: process.platform === 'win32' }, async () => {
    const { cloneGitRepo } = await import('../core/git-clone.js');
    const root = tmp();
    let cloned = null;
    try {
      execFileSync('git', ['init', '-q'], { cwd: root });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: root });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: root });
      fs.writeFileSync(path.join(root, 'a.js'), 'const a = 1;\n');
      execFileSync('git', ['add', '.'], { cwd: root });
      execFileSync('git', ['commit', '-qm', 'seed'], { cwd: root });
      cloned = cloneGitRepo(root);
      assert.equal(fs.statSync(cloned.tempDir).mode & 0o077, 0);
    } finally {
      cloned?.cleanup();
      cleanup(root);
    }
  });
});
