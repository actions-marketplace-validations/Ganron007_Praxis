import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  GitHistoryScanner, buildGitLogArgs, SECRET_ANCHOR_RE, isGeneratedHistoryPath,
  JSONL_MAX_ADDED_LINES, GIT_HISTORY_PATHSPEC_EXCLUDES,
} from '../agents/git-history-scanner.js';
import { Orchestrator } from '../agents/orchestrator.js';
import { SECRET_PATTERNS } from '../utils/patterns.js';

function makeRepo(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-githist-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const git = (...a) => execFileSync('git', a, { cwd: dir, stdio: 'pipe' });
  git('init', '--quiet', '-b', 'main');
  git('config', 'user.email', 'qa@example.invalid');
  git('config', 'user.name', 'QA');
  const commit = () => { git('add', '-A'); git('commit', '--quiet', '-m', 'seed'); };
  return { dir, git, commit };
}

const SK = 'sk-abcdefghijklmnopqrstuvwx'; // OpenAI-shaped (sk- + 24)
const AKIA = 'AKIAIOSFODNN7EXAMPLE'; // tokenizer.json-only secret
const GHP = `ghp_${'a'.repeat(36)}`; // .praxisignore-d only secret

test('PERF-01: git log uses single --diff-filter=AM and pathspec excludes', () => {
  const args = buildGitLogArgs('/repo', { maxCommits: 10, since: '2024-01-01' });
  assert.ok(args.includes('--diff-filter=AM'));
  assert.ok(!args.includes('--diff-filter=A') && !args.includes('--diff-filter=M'));
  for (const ex of GIT_HISTORY_PATHSPEC_EXCLUDES) assert.ok(args.includes(ex), ex);
  assert.ok(args.some(a => a.includes('tokenizer.json')));
  const sep = args.indexOf('--');
  assert.ok(sep > args.indexOf('--since=2024-01-01'), '--since must precede pathspec separator');
  assert.equal(args[sep + 1], ':*');
});

test('PERF-01: generated artifact path matcher', () => {
  for (const p of ['tokenizer.json', 'a/b/tokenizer.json', 'x/yarn.lock', 'package-lock.json', 'pnpm-lock.yaml', 'dist/app.min.js', 'src/m.js.map', 'foo.lock'])
    assert.equal(isGeneratedHistoryPath(p), true, p);
  for (const p of ['src/app.js', 'data.jsonl', '.env', 'config.yaml', 'notes.md'])
    assert.equal(isGeneratedHistoryPath(p), false, p);
});

test('PERF-01: anchor prefilter parity across all SECRET_PATTERNS', () => {
  const A = c => 'a'.repeat(c);
  const specials = new Map(Object.entries({
    'Discord Bot Token': `${'M'}${A(23)}.${A(6)}.${A(27)}`,
    'Telegram Bot Token': `12345678:${A(35)}`,
    'Mailchimp API Key': `${'a'.repeat(32)}-us1`,
    'Twilio API Key': `SK${'a'.repeat(32)}`,
    'Twilio Account SID': `AC${'a'.repeat(32)}`,
    'Heroku API Key': 'heroku 123e4567-e89b-12d3-a456-426614174000',
    'Slack Token': `xoxb-1234567890-1234567890${A(4)}`,
    'SendGrid API Key': `SG.${A(22)}.${A(43)}`,
    'Airtable API Key': `pat${A(14)}.${'a'.repeat(64)}`,
    'Upstash Redis REST Token': `AX${A(34)}`,
    'Database URL with Credentials': 'postgres://user:pass@db.example.com/app',
    'Neon Database Connection String': 'postgres://u:p@ep-x.neon.tech/db',
    'MongoDB Atlas Connection String': 'mongodb+srv://u:p@cluster.mongodb.net/db',
    'Turso Database URL': 'libsql://db-abc.turso.io',
    'Convex Deployment URL': 'https://abc-def-1.convex.cloud',
    'Discord Webhook': 'https://discord.com/api/webhooks/1234567890/abcdef',
    'Slack Webhook': 'https://hooks.slack.com/services/T123456/B123456/abcdef',
    'Sentry DSN': `https://${'a'.repeat(32)}@o123.ingest.sentry.io/456`,
    'Private Key Block': '-----BEGIN RSA PRIVATE KEY-----',
    'OpenAI API Key': `sk-${A(24)}`,
    'OpenAI Project Key': `sk-proj-${A(48)}`,
    'Anthropic API Key': `sk-ant-${A(32)}`,
    'Mailgun API Key': `key-${A(32)}`,
    'Resend API Key': `re_${A(32)}`,
    'Render API Key': `rnd_${A(32)}`,
    'Stytch Secret Key': `secret-live-${A(30)}`,
    'Okta API Token': `okta_api_token = "00${A(38)}"`,
    'Azure Storage Connection String': `DefaultEndpointsProtocol=https;AccountName=x;AccountKey=${'A'.repeat(44)}`,
    'AWS Session Token': `aws_session_token = "${A(100)}"`,
    'Stripe Restricted Key': `rk_live_${A(24)}`,
    'Square OAuth Token': `sq0atp-${A(22)}`,
    'LaunchDarkly SDK Key': 'sdk-123e4567-e89b-12d3-a456-426614174000',
    'Generic API Key Assignment': `api_key = "${A(20)}"`,
    'Generic Secret Assignment': `secret = "${A(20)}"`,
    'Bearer Token in Code': `"Bearer ${A(20)}"`,
    'Basic Auth Header': `"Basic ${A(20)}"`,
    'Private Key in Environment Variable': 'PRIVATE_KEY = "abc"',
  }));
  const unanchored = [];
  for (const p of SECRET_PATTERNS) {
    if (specials.has(p.rule)) {
      const sample = specials.get(p.rule);
      p.regex.lastIndex = 0;
      if (!p.regex.test(sample)) unanchored.push(`${p.rule} (special exemplar does not match its own pattern)`);
      else if (!SECRET_ANCHOR_RE.test(sample)) unanchored.push(`${p.rule} (special)`);
      continue;
    }
    // Longest literal-ish run outside character classes/groups in the source.
    const src = p.regex.source.replace(/\[[^\]]*\]/g, ' ').replace(/\\(.)/g, '$1');
    const lits = src.match(/[A-Za-z][A-Za-z0-9_.-]{2,}/g) || [];
    const lit = lits.sort((a, b) => b.length - a.length)[0] || '';
    const sample = `${lit} ${A(6)}`;
    if (!SECRET_ANCHOR_RE.test(sample)) unanchored.push(`${p.rule} (lit=${lit})`);
  }
  assert.deepEqual(unanchored, [], `anchor misses patterns: ${unanchored.join('; ')}`);
  // Negative control: plain prose/code lines without secrets stay rejected.
  for (const line of ['const total = price * quantity;', 'return users.filter(u => u.active);', '// TODO refactor this module', 'hello world this is a test'])
    assert.equal(SECRET_ANCHOR_RE.test(line), false, line);
});

test('PERF-01: tokenizer + praxisignored history skipped, normal history found', async (t) => {
  const { dir, commit } = makeRepo(t);
  fs.writeFileSync(path.join(dir, 'app.js'), `const k = "${SK}";\n`);
  fs.writeFileSync(path.join(dir, 'tokenizer.json'), JSON.stringify({ t: AKIA }));
  fs.writeFileSync(path.join(dir, 'ignored.js'), `const g = "${GHP}";\n`);
  fs.writeFileSync(path.join(dir, '.praxisignore'), 'ignored.js\n');
  commit();
  const scanner = new GitHistoryScanner();
  const findings = await scanner.analyze({ rootPath: dir, options: {} });
  const titles = findings.map(f => f.title).join(' | ');
  assert.ok(findings.length >= 1, 'normal-file history secret must be found');
  assert.ok(!titles.includes('AWS Access Key ID'), 'tokenizer.json history must be pathspec-excluded');
  assert.ok(!titles.includes('GitHub Personal Access Token'), '.praxisignore-d history must be skipped (per-file cache)');
});

test('PERF-01: .jsonl added-line budget latches (early secret found, late secret skipped)', async (t) => {
  const { dir, commit } = makeRepo(t);
  const filler = Array.from({ length: JSONL_MAX_ADDED_LINES + 50 }, () => '{"row":true}');
  fs.writeFileSync(path.join(dir, 'early.jsonl'), `{"k":"${SK}"}\n${filler.slice(0, 10).join('\n')}\n`);
  fs.writeFileSync(path.join(dir, 'late.jsonl'), `${filler.join('\n')}\n{"k":"${SK}"}\n`);
  commit();
  const scanner = new GitHistoryScanner();
  const findings = await scanner.analyze({ rootPath: dir, options: {} });
  const files = findings.map(f => path.basename(f.file));
  assert.ok(files.includes('early.jsonl'), 'secret inside jsonl budget must be found');
  assert.ok(!files.includes('late.jsonl'), 'secret beyond jsonl budget must be latched-skip');
});

test('PERF-01: pre-aborted signal rejects; orchestrator abort reaches cooperating agents', async () => {
  const scanner = new GitHistoryScanner();
  assert.equal(scanner.timeoutMs, 60000);
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    scanner.analyze({ rootPath: os.tmpdir(), options: {}, signal: ac.signal }),
    /aborted/i,
  );

  const orch = new Orchestrator();
  let sawAbort = false;
  const fake = {
    name: 'FakeSlow', category: 'injection',
    analyze(ctx) {
      return new Promise((resolve) => {
        ctx.signal.addEventListener('abort', () => { sawAbort = true; resolve([]); }, { once: true });
      });
    },
  };
  await assert.rejects(orch.runAgent(fake, { rootPath: os.tmpdir() }, 60), /timed out after 0\.06s/);
  assert.equal(sawAbort, true, 'timeout must abort the agent signal');
});
