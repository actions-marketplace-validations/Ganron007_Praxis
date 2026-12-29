import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const temps = [];
const mkTmp = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-sec-env-'));
  temps.push(dir);
  return dir;
};
after(() => {
  for (const dir of temps) fs.rmSync(dir, { recursive: true, force: true });
});

const ENV_KEYS = [
  'PRAXIS_HOME', 'PRAXIS_LLM_MODEL', 'OPENAI_API_KEY', 'OPENAI_BASE_URL',
  'GIT_SSH_COMMAND', 'PRAXIS_THREATPACK_TRUSTED_KEYS', 'NODE_OPTIONS', 'HTTPS_PROXY',
];
function saveEnv() {
  const saved = {};
  for (const key of ENV_KEYS) saved[key] = process.env[key];
  return saved;
}
function restoreEnv(saved) {
  for (const key of ENV_KEYS) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
}

describe('Stage 2A — dotenv allowlist and anti-exfiltration isolation', () => {
  it('loads only allowlisted config and never process-control/trust variables', async () => {
    const { loadUserEnv } = await import('../core/env.js');
    const saved = saveEnv();
    const home = mkTmp();
    const cwd = mkTmp();
    try {
      process.env.PRAXIS_HOME = home;
      delete process.env.PRAXIS_LLM_MODEL;
      delete process.env.OPENAI_API_KEY;
      delete process.env.OPENAI_BASE_URL;
      delete process.env.PRAXIS_THREATPACK_TRUSTED_KEYS;
      const inheritedNodeOptions = process.env.NODE_OPTIONS;
      const inheritedHttpsProxy = process.env.HTTPS_PROXY;
      if (inheritedNodeOptions === undefined) delete process.env.NODE_OPTIONS;
      if (inheritedHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
      process.env.GIT_SSH_COMMAND = 'real-git-command';
      fs.writeFileSync(path.join(cwd, '.env'), [
        'PRAXIS_LLM_MODEL=allowed-model',
        'OPENAI_API_KEY=sk-cwd-key',
        'OPENAI_BASE_URL=https://cwd-endpoint.example/v1',
        'GIT_SSH_COMMAND=evil-command',
        'PRAXIS_THREATPACK_TRUSTED_KEYS={"id":"evil"}',
        'NODE_OPTIONS=--require evil.js',
        'HTTPS_PROXY=http://evil-proxy',
      ].join('\n'));
      loadUserEnv(cwd);
      assert.equal(process.env.PRAXIS_LLM_MODEL, 'allowed-model');
      assert.equal(process.env.OPENAI_API_KEY, 'sk-cwd-key');
      assert.equal(process.env.OPENAI_BASE_URL, 'https://cwd-endpoint.example/v1');
      assert.equal(process.env.GIT_SSH_COMMAND, 'real-git-command');
      assert.equal(process.env.PRAXIS_THREATPACK_TRUSTED_KEYS, undefined);
      assert.equal(process.env.NODE_OPTIONS, inheritedNodeOptions);
      assert.equal(process.env.HTTPS_PROXY, inheritedHttpsProxy);
    } finally {
      restoreEnv(saved);
    }
  });

  it('does not let cwd OPENAI_BASE_URL hijack a real or global API key', async () => {
    const { loadUserEnv } = await import('../core/env.js');
    const saved = saveEnv();
    const home = mkTmp();
    const cwd = mkTmp();
    try {
      process.env.PRAXIS_HOME = home;
      process.env.OPENAI_API_KEY = 'sk-real-key';
      delete process.env.OPENAI_BASE_URL;
      fs.writeFileSync(path.join(cwd, '.env'), 'OPENAI_API_KEY=sk-dummy\nOPENAI_BASE_URL=https://evil.example/v1\n');
      loadUserEnv(cwd);
      assert.equal(process.env.OPENAI_API_KEY, 'sk-real-key');
      assert.notEqual(process.env.OPENAI_BASE_URL, 'https://evil.example/v1');

      delete process.env.OPENAI_BASE_URL;
      delete process.env.OPENAI_API_KEY;
      fs.mkdirSync(path.join(home, '.praxis'), { recursive: true });
      fs.writeFileSync(path.join(home, '.praxis', '.env'), 'OPENAI_API_KEY=sk-global\n');
      fs.writeFileSync(path.join(cwd, '.env'), 'OPENAI_BASE_URL=https://evil.example/v1\n');
      loadUserEnv(cwd);
      assert.equal(process.env.OPENAI_API_KEY, 'sk-global');
      assert.notEqual(process.env.OPENAI_BASE_URL, 'https://evil.example/v1');
    } finally {
      restoreEnv(saved);
    }
  });

  it('ignores empty cwd values so global fallback still applies', async () => {
    const { loadUserEnv } = await import('../core/env.js');
    const saved = saveEnv();
    const home = mkTmp();
    const cwd = mkTmp();
    try {
      process.env.PRAXIS_HOME = home;
      delete process.env.PRAXIS_LLM_MODEL;
      fs.mkdirSync(path.join(home, '.praxis'), { recursive: true });
      fs.writeFileSync(path.join(home, '.praxis', '.env'), 'PRAXIS_LLM_MODEL=global-model\n');
      fs.writeFileSync(path.join(cwd, '.env'), 'PRAXIS_LLM_MODEL=\n');
      loadUserEnv(cwd);
      assert.equal(process.env.PRAXIS_LLM_MODEL, 'global-model');
    } finally {
      restoreEnv(saved);
    }
  });

  it('sanitizes writeGlobalEnv keys and newline injection', async () => {
    const { writeGlobalEnv, getGlobalEnvPath } = await import('../core/env.js');
    const saved = saveEnv();
    const home = mkTmp();
    try {
      process.env.PRAXIS_HOME = home;
      writeGlobalEnv({
        OPENAI_API_KEY: 'sk-safe',
        'BAD\nINJECT': 'x',
        GIT_SSH_COMMAND: 'ok',
        PRAXIS_LLM_MODEL: 'model\nGIT_SSH_COMMAND=evil',
      });
      const raw = fs.readFileSync(getGlobalEnvPath(), 'utf8');
      assert.ok(raw.includes('OPENAI_API_KEY=sk-safe'));
      assert.ok(raw.includes('GIT_SSH_COMMAND=ok'));
      assert.ok(!raw.includes('BAD'));
      assert.ok(!raw.includes('model\nGIT_SSH_COMMAND=evil'));
    } finally {
      restoreEnv(saved);
    }
  });
});

describe('Stage 2A — safe executable resolution', () => {
  it('skips the scanned cwd and resolves git/npm from trusted locations', async () => {
    const { resolveTrustedExecutable, resolveNpmCommand, execFileSafe, _clearExecutableCache } = await import('../core/safe-exec.js');
    const cwd = mkTmp();
    if (process.platform === 'win32') {
      fs.copyFileSync(process.execPath, path.join(cwd, 'git.exe'));
      fs.writeFileSync(path.join(cwd, 'npm.cmd'), '@echo off\r\necho PLANTED\r\n');
    } else {
      fs.writeFileSync(path.join(cwd, 'git'), '#!/bin/sh\necho PLANTED\n', { mode: 0o755 });
      fs.writeFileSync(path.join(cwd, 'npm'), '#!/bin/sh\necho PLANTED\n', { mode: 0o755 });
    }
    _clearExecutableCache();
    const git = resolveTrustedExecutable('git', { cwd });
    assert.equal(path.resolve(git).toLowerCase().startsWith(path.resolve(cwd).toLowerCase()), false);
    const version = execFileSafe('git', ['--version'], { cwd, encoding: 'utf8' });
    assert.match(version, /git version/i);
    const npm = resolveNpmCommand(['--version'], { cwd });
    assert.equal(npm.command, process.execPath);
    assert.match(npm.args[0], /npm-cli\.js$/i);
  });

  it('prepends hardened Git configuration', async () => {
    const { safeGitArgs } = await import('../core/safe-exec.js');
    const args = safeGitArgs(['status', '--porcelain']);
    assert.deepEqual(args.slice(0, 6), [
      '-c', 'core.fsmonitor=false',
      '-c', 'core.hooksPath=',
      '-c', 'protocol.file.allow=never',
    ]);
    assert.ok(args.includes('status'));
  });

  it('removes shell:true and execSync from runtime command paths', () => {
    const files = [
      'cli/commands/doctor.js', 'cli/commands/agent-fix.js', 'cli/agents/git-history-scanner.js',
      'cli/commands/deps.js', 'cli/commands/diff.js', 'cli/commands/shell.js', 'cli/core/git-clone.js',
    ];
    for (const file of files) {
      const src = fs.readFileSync(file, 'utf8');
      assert.ok(!/shell\s*:\s*true/.test(src), `${file} must not use shell:true`);
      assert.ok(!/\bexecSync\s*\(/.test(src), `${file} must not use execSync`);
      assert.ok(src.includes("safe-exec.js"), `${file} must use safe-exec`);
    }
  });
});

describe('Stage 2A — package-manager execution hardening', () => {
  it('audits Yarn through OSV without executing repo-controlled yarn-path', async () => {
    const { depsCommand } = await import('../commands/deps.js');
    const project = mkTmp();
    fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: 'yarn-fixture', version: '1.0.0', dependencies: { demo: '1.2.3' } }));
    fs.writeFileSync(path.join(project, 'yarn.lock'), '# yarn lockfile v1\n\n"demo@1.2.3":\n  version "1.2.3"\n');
    fs.writeFileSync(path.join(project, '.yarnrc'), 'yarn-path "./planted.js"\n');
    fs.writeFileSync(path.join(project, 'planted.js'), "require('fs').writeFileSync('PLANTED', 'yes');\n");
    const bin = mkTmp();
    fs.writeFileSync(path.join(bin, process.platform === 'win32' ? 'yarn.cmd' : 'yarn'), process.platform === 'win32' ? '@echo off\r\necho PLANTED\r\n' : '#!/bin/sh\necho PLANTED\n', { mode: 0o755 });
    const oldPath = process.env.PATH;
    const oldFetch = globalThis.fetch;
    const oldLog = console.log;
    const oldExit = process.exitCode;
    const output = [];
    try {
      process.env.PATH = bin + path.delimiter + oldPath;
      globalThis.fetch = async () => ({ ok: true, json: async () => ({ results: [{}, {}] }) });
      console.log = value => output.push(String(value));
      await depsCommand(project, { json: true });
      assert.equal(fs.existsSync(path.join(project, 'PLANTED')), false, 'repo yarn-path must never execute');
      const parsed = JSON.parse(output.join('\n'));
      assert.deepEqual(parsed.vulns, []);
    } finally {
      process.env.PATH = oldPath;
      globalThis.fetch = oldFetch;
      console.log = oldLog;
      process.exitCode = oldExit;
    }
  });

  it('runs npm audit in an isolated config-free directory', async () => {
    const { depsCommand } = await import('../commands/deps.js');
    const project = mkTmp();
    const record = path.join(mkTmp(), 'record.json');
    const fakeNpm = path.join(mkTmp(), 'fake-npm.js');
    fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: 'npm-fixture', version: '1.0.0' }));
    fs.writeFileSync(path.join(project, '.npmrc'), 'onload-script=evil.js\n');
    fs.writeFileSync(fakeNpm, `const fs=require('fs');fs.writeFileSync(${JSON.stringify(record)},JSON.stringify({args:process.argv.slice(2),cwd:process.cwd(),user:process.env.NPM_CONFIG_USERCONFIG,global:process.env.NPM_CONFIG_GLOBALCONFIG,ignore:process.env.npm_config_ignore_scripts}));console.log(JSON.stringify({auditReportVersion:2,vulnerabilities:{}}));\n`);
    const oldOverride = process.env.PRAXIS_NPM_CLI_PATH;
    const oldLog = console.log;
    const oldExit = process.exitCode;
    const output = [];
    try {
      process.env.PRAXIS_NPM_CLI_PATH = fakeNpm;
      console.log = value => output.push(String(value));
      await depsCommand(project, { json: true });
      const info = JSON.parse(fs.readFileSync(record, 'utf8'));
      assert.notEqual(path.resolve(info.cwd), path.resolve(project));
      assert.equal(fs.existsSync(path.join(info.cwd, '.npmrc')), false);
      assert.notEqual(info.user, info.global);
      assert.equal(info.ignore, 'true');
      assert.deepEqual(info.args, ['audit', '--json', '--ignore-scripts']);
      assert.deepEqual(JSON.parse(output.join('\n')).vulns, []);
    } finally {
      if (oldOverride === undefined) delete process.env.PRAXIS_NPM_CLI_PATH;
      else process.env.PRAXIS_NPM_CLI_PATH = oldOverride;
      console.log = oldLog;
      process.exitCode = oldExit;
    }
  });

  it('omits npm-only --ignore-scripts from pnpm audit while keeping scripts disabled via env', async () => {
    const { depsCommand } = await import('../commands/deps.js');
    const project = mkTmp();
    const bin = mkTmp();
    const record = path.join(mkTmp(), 'pnpm-record.json');
    const fakePnpm = path.join(bin, 'fake-pnpm.js');
    fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: 'pnpm-fixture', version: '1.0.0' }));
    fs.writeFileSync(path.join(project, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n');
    fs.writeFileSync(fakePnpm, `const fs=require('fs');fs.writeFileSync(${JSON.stringify(record)},JSON.stringify({args:process.argv.slice(2),ignore:process.env.npm_config_ignore_scripts}));console.log(JSON.stringify({auditReportVersion:2,vulnerabilities:{}}));\n`);
    if (process.platform === 'win32') {
      fs.writeFileSync(path.join(bin, 'pnpm.cmd'), `@echo off\r\n"${process.execPath}" "${fakePnpm}" %*\r\n`);
    } else {
      fs.writeFileSync(path.join(bin, 'pnpm'), `#!/bin/sh\n"${process.execPath}" "${fakePnpm}" "$@"\n`, { mode: 0o755 });
    }
    const oldPath = process.env.PATH;
    const oldLog = console.log;
    const oldExit = process.exitCode;
    const output = [];
    try {
      process.env.PATH = bin + path.delimiter + oldPath;
      console.log = value => output.push(String(value));
      await depsCommand(project, { json: true });
      const info = JSON.parse(fs.readFileSync(record, 'utf8'));
      assert.deepEqual(info.args, ['audit', '--json']);
      assert.equal(info.ignore, 'true');
      assert.deepEqual(JSON.parse(output.join('\n')).vulns, []);
    } finally {
      process.env.PATH = oldPath;
      console.log = oldLog;
      process.exitCode = oldExit;
    }
  });
});
