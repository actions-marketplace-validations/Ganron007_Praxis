/**
 * GitHub Action entry — inline PR suggestions (FEAT-04).
 *
 * Pins: unified-diff line mapping (added/context lines only), the
 * high-confidence autofix gate (deterministic AUTOFIX_RULES only, optional
 * allowlist), out-of-diff/no-op/missing-line safety, and a full runAction
 * simulation with an injected gh recorder proving the review payload shape.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  parseDiffAddedLines,
  buildInlineSuggestions,
  buildScanArgs,
  runAction,
} from '../integrations/github-action.js';

const DIFF = [
  'diff --git a/app.js b/app.js',
  '--- a/app.js',
  '+++ b/app.js',
  '@@ -1,3 +1,4 @@',
  ' const a = 1;',
  '+const cfg = { rejectUnauthorized: false };',
  ' const b = 2;',
  '-const old = 3;',
  '+const c = 4;',
  '@@ -10,2 +11,2 @@ section',
  ' const x = 10;',
  '-const y = 11;',
  '+const z = 12;',
  'diff --git a/new.js b/new.js',
  '--- /dev/null',
  '+++ b/new.js',
  '@@ -0,0 +1,2 @@',
  '+const n1 = 1;',
  '+const n2 = 2;',
  '\\ No newline at end of file',
  '',
].join('\n');

describe('FEAT-04 parseDiffAddedLines', () => {
  it('maps added and context lines per file, skipping deletions and meta lines', () => {
    const map = parseDiffAddedLines(DIFF);
    assert.deepEqual([...(map.get('app.js') || [])].sort((a, b) => a - b), [1, 2, 3, 4, 11, 12]);
    assert.deepEqual([...(map.get('new.js') || [])].sort((a, b) => a - b), [1, 2]);
  });

  it('handles CRLF diffs without phantom lines', () => {
    const crlf = DIFF.replace(/\n/g, '\r\n');
    const map = parseDiffAddedLines(crlf);
    assert.deepEqual([...(map.get('app.js') || [])].sort((a, b) => a - b), [1, 2, 3, 4, 11, 12]);
    assert.deepEqual([...(map.get('new.js') || [])].sort((a, b) => a - b), [1, 2]);
  });

  it('does not attach metadata/binary lines to the previous file across headers', () => {
    const multi = [
      'diff --git a/app.js b/app.js',
      'index 1111111..2222222 100644',
      '--- a/app.js',
      '+++ b/app.js',
      '@@ -1 +1 @@',
      '+const a = 1;',
      'diff --git a/x.bin b/x.bin',
      'index 3333333..4444444 100644',
      'Binary files a/x.bin and b/x.bin differ',
      'diff --git a/b.js b/b.js',
      'index 5555555..6666666 100644',
      '--- a/b.js',
      '+++ b/b.js',
      '@@ -5 +5,2 @@',
      ' const pre = 0;',
      '+const b = 2;',
    ].join('\n');
    const map = parseDiffAddedLines(multi);
    assert.deepEqual([...(map.get('app.js') || [])], [1], 'index/meta lines must not phantom-advance app.js');
    assert.equal(map.has('x.bin'), false, 'binary file must not gain line entries');
    assert.deepEqual([...(map.get('b.js') || [])].sort((a, b) => a - b), [5, 6]);
  });

  it('inline-suggestion path fetches a missing base SHA on shallow checkouts', () => {
    const src = fs.readFileSync(new URL('../integrations/github-action.js', import.meta.url), 'utf8');
    assert.ok(src.includes("'cat-file'"), 'must probe for the base commit before diffing');
    assert.ok(src.includes("['fetch', '--depth', '1', 'origin', shaS]"), 'must fetch the base SHA on demand');
  });

  it('tolerates empty/garbage diffs', () => {
    assert.equal(parseDiffAddedLines('').size, 0);
    assert.equal(parseDiffAddedLines('not a diff').size, 0);
    assert.equal(parseDiffAddedLines(null).size, 0);
  });
});

describe('FEAT-04 buildInlineSuggestions', () => {
  const diffMap = parseDiffAddedLines(DIFF);
  const lines = {
    'app.js': { 2: 'const cfg = { rejectUnauthorized: false };', 4: 'const c = 4;' },
  };
  const lineOf = (file, line) => lines[file]?.[line] ?? null;

  const tlsFinding = (over = {}) => ({
    file: 'app.js', line: 2, rule: 'TLS_REJECT_UNAUTHORIZED', severity: 'high', ...over,
  });

  it('emits a suggestion block for an in-diff autofix finding', () => {
    const out = buildInlineSuggestions([tlsFinding()], diffMap, { lineOf });
    assert.equal(out.length, 1);
    assert.equal(out[0].path, 'app.js');
    assert.equal(out[0].line, 2);
    assert.equal(out[0].side, 'RIGHT');
    assert.match(out[0].body, /```suggestion\nconst cfg = \{ rejectUnauthorized: true \/\/ TODO: configure proper CA bundle \};\n```/);
  });

  it('skips out-of-diff lines, non-autofix rules, and no-op transforms', () => {
    // Line 4 is in-diff but this rule has no deterministic autofix.
    assert.equal(buildInlineSuggestions([{ file: 'app.js', line: 4, rule: 'SOME_OTHER_RULE' }], diffMap, { lineOf }).length, 0);
    // In-diff line whose text the transform does not change.
    assert.equal(buildInlineSuggestions([tlsFinding({ line: 4 })], diffMap, { lineOf: () => 'const c = 4;' }).length, 0);
    // Missing line text (file unreadable) — skip, never crash.
    assert.equal(buildInlineSuggestions([tlsFinding()], diffMap, { lineOf: () => null }).length, 0);
    // Out-of-diff line number entirely.
    assert.equal(buildInlineSuggestions([tlsFinding({ line: 99 })], diffMap, { lineOf }).length, 0);
  });

  it('honours an explicit allowlist (rule or alias)', () => {
    assert.equal(buildInlineSuggestions([tlsFinding()], diffMap, { lineOf, allowlist: new Set(['DOCKER_LATEST_TAG']) }).length, 0);
    assert.equal(buildInlineSuggestions([tlsFinding()], diffMap, { lineOf, allowlist: new Set(['TLS_REJECT_UNAUTHORIZED']) }).length, 1);
    // Alias of the same autofix rule admits the finding too.
    const aliasFinding = tlsFinding({ rule: 'TLS_REJECT_UNAUTH_FALSE' });
    assert.equal(buildInlineSuggestions([aliasFinding], diffMap, { lineOf, allowlist: new Set(['TLS_REJECT_UNAUTH_FALSE']) }).length, 1);
  });

  it('matches non-root inputs.path findings via pathPrefix', () => {
    const prefixed = parseDiffAddedLines(DIFF.replaceAll('app.js', 'sub/app.js'));
    const out = buildInlineSuggestions([tlsFinding()], prefixed, { lineOf, pathPrefix: 'sub' });
    assert.equal(out.length, 1);
    assert.equal(out[0].path, 'sub/app.js');
    // Without the prefix, scan-relative findings must not match.
    assert.equal(buildInlineSuggestions([tlsFinding()], prefixed, { lineOf }).length, 0);
  });

  it('buildScanArgs includes findings when inline suggestions are on', () => {
    const on = buildScanArgs({ inlineSuggestions: 'true' });
    assert.ok(on.includes('--include-findings'));
    const off = buildScanArgs({});
    assert.ok(!off.includes('--include-findings'));
  });

  it('ENG-03 buildScanArgs wires min-tier (head scan only)', () => {
    const on = buildScanArgs({ minTier: 'proven' });
    const idx = on.indexOf('--min-tier');
    assert.ok(idx >= 0 && on[idx + 1] === 'proven', on.join(' '));
    const base = buildScanArgs({ minTier: 'proven' }, { base: true });
    assert.ok(!base.includes('--min-tier'), 'baseline scan must not carry the gate tier');
    assert.ok(!buildScanArgs({}).includes('--min-tier'));
  });
});

describe('FEAT-04 runAction integration (injected gh)', () => {
  it('posts summary comment + inline review for an introduced autofix finding', async () => {
    const git = (cwd, args) => execFileSync('git', args, { cwd, encoding: 'utf8' });
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-action-test-'));
    try {
      const bare = path.join(tmpRoot, 'origin.git');
      const repo = path.join(tmpRoot, 'work');
      execFileSync('git', ['init', '--bare', '-q', bare], { encoding: 'utf8' });
      execFileSync('git', ['clone', '-q', bare, repo], { encoding: 'utf8' });
      git(repo, ['config', 'user.email', 'e2e@praxis.local']);
      git(repo, ['config', 'user.name', 'E2E']);
      fs.writeFileSync(path.join(repo, 'app.js'), 'const v = 1;\nmodule.exports = v;\n');
      git(repo, ['add', '-A']); git(repo, ['commit', '-qm', 'base']);
      git(repo, ['push', '-q', 'origin', 'HEAD:master']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']).trim();
      fs.writeFileSync(path.join(repo, 'app.js'), 'const v = 1;\nconst cfg = { rejectUnauthorized: false };\nmodule.exports = v;\n');
      git(repo, ['add', '-A']); git(repo, ['commit', '-qm', 'pr: tls']);

      const calls = [];
      const execGh = (args) => {
        const inputIdx = args.indexOf('--input');
        calls.push({
          text: args.join(' '),
          body: inputIdx >= 0 ? fs.readFileSync(args[inputIdx + 1], 'utf8') : null,
        });
        return args.includes('--paginate') ? '[]' : '{}';
      };
      const ghOut = path.join(tmpRoot, 'out.txt');
      const summaryPath = path.join(tmpRoot, 'summary.md');
      const runnerTemp = path.join(tmpRoot, 'runner');
      fs.mkdirSync(runnerTemp, { recursive: true });
      const env = {
        ...process.env,
        PRAXIS_INPUT_PATH: '.',
        PRAXIS_INPUT_THRESHOLD: '75',
        PRAXIS_INPUT_FAIL_ON: '',
        PRAXIS_INPUT_ALWAYS_FAIL_ON: '',
        PRAXIS_INPUT_SARIF: 'false',
        PRAXIS_INPUT_DEEP: 'false',
        PRAXIS_INPUT_DEPS: 'false',
        PRAXIS_INPUT_BASELINE: 'false',
        PRAXIS_INPUT_NET_NEW: 'true',
        PRAXIS_INPUT_FAIL_ON_NEW: 'high',
        PRAXIS_INPUT_INLINE_SUGGESTIONS: 'true',
        PRAXIS_INPUT_COMMENT: 'true',
        PRAXIS_BASE_SHA: baseSha,
        PRAXIS_PR_NUMBER: '7',
        GITHUB_EVENT_NAME: 'pull_request',
        GITHUB_WORKSPACE: repo,
        GITHUB_REPOSITORY: 'e2e-owner/e2e-repo',
        GITHUB_RUN_ID: '42',
        GITHUB_SERVER_URL: 'https://github.com',
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: summaryPath,
        RUNNER_TEMP: runnerTemp,
      };
      const gate = await runAction(env, { execGh });
      assert.ok(gate && typeof gate.pass === 'boolean');
      const outputs = fs.readFileSync(ghOut, 'utf8');
      assert.match(outputs, /^fail=/m);
      const reviewCall = calls.find(c => c.text.includes('/pulls/7/reviews'));
      assert.ok(reviewCall, `expected a reviews POST, calls: ${calls.map(c => c.text).join(' | ')}`);
      const parsed = JSON.parse(reviewCall.body);
      assert.equal(parsed.event, 'COMMENT');
      assert.equal(parsed.comments.length, 1);
      assert.equal(parsed.comments[0].path, 'app.js');
      assert.equal(parsed.comments[0].line, 2);
      assert.match(parsed.comments[0].body, /```suggestion\nconst cfg = \{ rejectUnauthorized: true/);
      // Summary comment also posted (create path, no existing marker).
      assert.ok(calls.some(c => c.text.includes('/issues/7/comments')), 'summary comment POST expected');
      assert.match(fs.readFileSync(summaryPath, 'utf8'), /Praxis Security Report/);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
