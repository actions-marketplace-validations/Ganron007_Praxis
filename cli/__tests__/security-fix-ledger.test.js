import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-sec-fix-'));
const cleanup = dir => fs.rmSync(dir, { recursive: true, force: true });
const hash = value => createHash('sha256').update(value).digest('hex');

describe('Stage 2A — fix path and undo ledger hardening', () => {
  it('rejects Windows ADS, device names, and normalization-ambiguous paths', async () => {
    const { validatePlan } = await import('../core/fix-plan.js');
    const { resolveProjectFile, isUnsafeWindowsPath } = await import('../core/fs.js');
    const root = tmp();
    try {
      for (const candidate of ['.env::$DATA', 'file.txt:stream', 'CON', 'NUL.txt', 'COM1.js', 'LPT1.js']) {
        assert.equal(isUnsafeWindowsPath(candidate), true, candidate);
        assert.throws(() => resolveProjectFile(root, candidate), /unsafe/, candidate);
        assert.equal(validatePlan(root, { files: [{ path: candidate, create: true, content: 'x' }] }).ok, false, candidate);
      }
    } finally {
      cleanup(root);
    }
  });

  it('refuses unhashed and empty-find forged undo plans without changing files', async () => {
    const { reversePlan } = await import('../core/fix-plan.js');
    const root = tmp();
    try {
      const file = path.join(root, 'victim.txt');
      fs.writeFileSync(file, 'KEEP');
      assert.throws(() => reversePlan(root, {
        files: [{ path: 'victim.txt', edits: [{ find: '', replace: 'KEEP' }] }],
      }), /missing afterHash/);
      assert.throws(() => reversePlan(root, {
        files: [{ path: 'victim.txt', _afterHash: hash('KEEP'), edits: [{ find: '', replace: 'KEEP' }] }],
      }), /invalid reverse edit/);
      assert.equal(fs.readFileSync(file, 'utf8'), 'KEEP');
    } finally {
      cleanup(root);
    }
  });

  it('refuses forged create deletion when the recorded hash does not match', async () => {
    const { reversePlan } = await import('../core/fix-plan.js');
    const root = tmp();
    try {
      const file = path.join(root, 'created.txt');
      fs.writeFileSync(file, 'DATA');
      assert.throws(() => reversePlan(root, {
        files: [{ path: 'created.txt', create: true, content: 'DATA', _afterHash: '0'.repeat(64) }],
      }), /changed since fix/);
      assert.equal(fs.existsSync(file), true);
    } finally {
      cleanup(root);
    }
  });

  it('blocks .praxis symlink escapes when writing the ledger', async () => {
    const { logFix } = await import('../commands/agent-fix.js');
    const root = tmp();
    const outside = tmp();
    try {
      fs.symlinkSync(outside, path.join(root, '.praxis'), process.platform === 'win32' ? 'junction' : 'dir');
      assert.throws(() => logFix(root, { file: 'a.js', plan: { files: [] } }), /symlink|escapes|unsafe/i);
      assert.equal(fs.existsSync(path.join(outside, 'fixes.jsonl')), false);
    } finally {
      cleanup(root);
      cleanup(outside);
    }
  });

  it('blocks a symlinked fixes.jsonl ledger', async () => {
    const { resolveFixLedger } = await import('../core/fix-plan.js');
    const root = tmp();
    const outside = tmp();
    try {
      fs.mkdirSync(path.join(root, '.praxis'));
      const target = path.join(outside, 'ledger.jsonl');
      fs.writeFileSync(target, '{}\n');
      try {
        fs.symlinkSync(target, path.join(root, '.praxis', 'fixes.jsonl'));
      } catch (err) {
        if (process.platform === 'win32' && err.code === 'EPERM') return;
        throw err;
      }
      assert.throws(() => resolveFixLedger(root), /symlink|unsafe/i);
    } finally {
      cleanup(root);
      cleanup(outside);
    }
  });

  it('protects execution-sensitive files unless they are the explicit target', async () => {
    const { validatePlan } = await import('../core/fix-plan.js');
    const root = tmp();
    try {
      fs.writeFileSync(path.join(root, 'package.json'), '{"name":"x"}\n');
      fs.mkdirSync(path.join(root, '.github', 'workflows'), { recursive: true });
      fs.writeFileSync(path.join(root, '.github', 'workflows', 'ci.yml'), 'name: x\n');
      const pkgPlan = { files: [{ path: 'package.json', edits: [{ find: '"x"', replace: '"y"' }] }] };
      const workflowPlan = { files: [{ path: '.github/workflows/ci.yml', edits: [{ find: 'name: x', replace: 'name: y' }] }] };
      assert.equal(validatePlan(root, pkgPlan, { targetFile: 'src/app.js' }).ok, false);
      assert.equal(validatePlan(root, pkgPlan, { targetFile: 'package.json' }).ok, true);
      assert.equal(validatePlan(root, workflowPlan, { targetFile: 'src/app.js' }).ok, false);
      assert.equal(validatePlan(root, workflowPlan, { targetFile: '.github/workflows/ci.yml' }).ok, true);
    } finally {
      cleanup(root);
    }
  });

  it('never auto-accepts multi-file or non-target plans', async () => {
    const { evaluateAutoAccept } = await import('../commands/agent-fix.js');
    assert.equal(evaluateAutoAccept({ autoLow: true }, 'low', {
      files: [{ path: 'a.js' }, { path: '.env.example', create: true, content: 'X=1' }],
    }, 'a.js').accept, false);
    assert.equal(evaluateAutoAccept({ autoLow: true }, 'low', {
      files: [{ path: 'other.js' }],
    }, 'a.js').accept, false);
    assert.equal(evaluateAutoAccept({ autoLow: true }, 'low', {
      files: [{ path: 'a.js' }],
    }, 'a.js').accept, true);
  });

  it('fails closed when Git state cannot be determined', async () => {
    const { _internals } = await import('../commands/agent-fix.js');
    const { _clearExecutableCache } = await import('../core/safe-exec.js');
    const oldPath = process.env.PATH;
    try {
      process.env.PATH = '';
      _clearExecutableCache();
      assert.equal(_internals.checkGitState(tmp()), 'error');
    } finally {
      process.env.PATH = oldPath;
      _clearExecutableCache();
    }
  });
});
