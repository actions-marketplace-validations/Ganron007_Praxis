/** Marketplace runner: argv-only execution, release-pinned CLI, and one gate decision. */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSafe, spawnSyncSafe } from '../core/safe-exec.js';
import { fileURLToPath } from 'url';
import { findAutofixRule, applyAutofix } from '../utils/autofix-rules.js';

const cli = fileURLToPath(new URL('../bin/praxis.js', import.meta.url));
const severities = ['critical', 'high', 'medium', 'low'];

export function buildScanArgs(inputs, { base = false, sarif = null } = {}) {
  const args = ['scan', 'ci', inputs.path || '.', '--json', '--threshold', base ? '0' : (inputs.threshold || '75')];
  if (inputs.deps === 'false') args.push('--no-deps');
  if (inputs.deep === 'true') args.push('--deep');
  if (!base && inputs.baseline === 'true') args.push('--baseline');
  if (!base && inputs.failOn) args.push('--fail-on', inputs.failOn);
  if (!base && inputs.alwaysFailOn) args.push('--always-fail-on', inputs.alwaysFailOn);
  if (!base && inputs.minTier) args.push('--min-tier', inputs.minTier);
  if (inputs.netNew === 'true' || inputs.inlineSuggestions === 'true') args.push('--include-findings');
  if (sarif) args.push('--sarif', sarif);
  return args;
}

export function parseScanResult(result) {
  if (result.error) throw result.error;
  if (![0, 1].includes(result.status)) throw new Error(`Praxis scan failed (exit ${result.status})`);
  let report;
  try { report = JSON.parse(result.stdout); } catch { throw new Error('Praxis scan did not produce valid JSON'); } // praxis-ignore AGENT_NO_OUTPUT_SCHEMA — subprocess stdout, not LLM output; fields are checked on the next line
  if (!report || typeof report.pass !== 'boolean' || !Number.isFinite(report.score)) {
    throw new Error('Praxis scan produced an invalid report');
  }
  if (result.status === 1 && report.pass) throw new Error('Praxis scan exit status disagrees with report');
  return report;
}

export function introducedFindings(base, head, floor = 'high') {
  const limit = severities.indexOf(floor);
  if (limit < 0) throw new Error(`Invalid fail-on-new severity: ${floor}`);
  if (!Array.isArray(base.findings) || !Array.isArray(head.findings)) throw new Error('Net-new gate requires finding lists from both scans');
  const identity = finding => `${finding.file}:${finding.rule}`;
  const existing = new Set(base.findings.map(identity));
  const introduced = head.findings.filter(finding => !existing.has(identity(finding)));
  return {
    total: introduced.length,
    blocking: introduced.filter(finding => {
      const severity = severities.indexOf(finding.severity);
      return severity >= 0 && severity <= limit;
    }).length,
  };
}

/**
 * Parse a unified diff into per-file sets of NEW-side line numbers that are
 * present in the diff (added or context lines). GitHub inline comments and
 * suggestions can only anchor on these lines; anything else must fall back
 * to summary-only reporting. Pure function — unit-tested directly.
 */
export function parseDiffAddedLines(diffText) {
  const byFile = new Map();
  let currentFile = null;
  let newLine = 0;
  for (const raw of String(diffText || '').split('\n')) {
    if (raw.startsWith('+++ ')) {
      const p = raw.slice(4).trim().split('\t')[0];
      currentFile = p === '/dev/null' ? null : (p.startsWith('b/') ? p.slice(2) : p);
      continue;
    }
    if (raw.startsWith('diff --git') || raw.startsWith('--- ')) {
      // Header boundary: metadata/binary lines until the next +++ must never
      // attach to the previous file's line set.
      currentFile = null;
      newLine = 0;
      continue;
    }
    const hunk = raw.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) { newLine = Number(hunk[1]); continue; }
    if (!currentFile || newLine === 0) continue;
    if (raw === '') continue; // trailing split artifact (real blank context lines are " " prefixed)
    if (raw.startsWith('\\')) continue; // "\ No newline at end of file" meta-line
    if (raw.startsWith('+') || !raw.startsWith('-')) {
      // Added and context lines both exist on the new side and are valid
      // inline-comment anchors; deletions do not advance the new counter.
      if (!byFile.has(currentFile)) byFile.set(currentFile, new Set());
      byFile.get(currentFile).add(newLine);
      newLine++;
    }
  }
  return byFile;
}

/**
 * Build GitHub inline suggestion comments for high-confidence autofix
 * findings that land on in-diff lines. Confidence gate: only deterministic
 * AUTOFIX_RULES transforms (optional allowlist narrows further); a finding
 * whose transform is a no-op for its actual line text is skipped, as are
 * out-of-diff lines — those stay summary-only and never crash posting.
 * `lineOf(file, line)` supplies current line text (injectable for tests).
 */
export function buildInlineSuggestions(findings, diffMap, { allowlist = null, lineOf, pathPrefix = '' } = {}) {
  const out = [];
  if (!Array.isArray(findings) || !diffMap || typeof lineOf !== 'function') return out;
  const prefix = String(pathPrefix || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
  for (const finding of findings) {
    const fixRule = findAutofixRule(finding.rule);
    if (!fixRule) continue;
    if (allowlist && !allowlist.has(finding.rule) && !allowlist.has(fixRule.rule)) continue;
    const relFile = String(finding.file || '').replace(/\\/g, '/').replace(/^\.\//, '');
    // Findings are relative to the scanned inputs.path root, diff keys are
    // repo-root relative — try the prefixed key for non-root scans.
    const candidates = prefix && prefix !== '.' ? [`${prefix}/${relFile}`, relFile] : [relFile];
    const matchedKey = candidates.find(k => diffMap.has(k));
    const lines = matchedKey ? diffMap.get(matchedKey) : undefined;
    if (!lines || !lines.has(Number(finding.line))) continue;
    const original = lineOf(finding.file, finding.line);
    if (typeof original !== 'string') continue;
    const fixed = applyAutofix(finding.rule, original);
    if (!fixed || fixed === original) continue;
    out.push({
      path: matchedKey,
      line: Number(finding.line),
      side: 'RIGHT',
      body: '```suggestion\n' + fixed + '\n```',
    });
  }
  return out;
}

export function evaluateGate(head, base, inputs) {
  if (!base) return { pass: head.pass, introduced: null };
  if (base.scanComplete === false) throw new Error('Base scan is incomplete; refusing to pass the net-new gate');
  const introduced = introducedFindings(base, head, inputs.failOnNew || 'high');
  return { pass: head.scanComplete !== false && head.floorPass !== false && introduced.blocking === 0, introduced };
}

function scan(inputs, cwd, options = {}) {
  const result = spawnSyncSafe(process.execPath, [cli, ...buildScanArgs(inputs, options)], {
    cwd, env: process.env, encoding: 'utf8', timeout: 20 * 60 * 1000, maxBuffer: 32 * 1024 * 1024,
  });
  // GitHub annotations go to stderr, keeping the JSON channel valid.
  if (result.stderr) process.stderr.write(result.stderr);
  return parseScanResult(result);
}

export async function runAction(env = process.env, deps = {}) {
  const execGh = typeof deps.execGh === 'function'
    ? deps.execGh
    : (args, opts) => execFileSafe('gh', args, opts);
  const inputs = {
    path: env.PRAXIS_INPUT_PATH, threshold: env.PRAXIS_INPUT_THRESHOLD,
    failOn: env.PRAXIS_INPUT_FAIL_ON, alwaysFailOn: env.PRAXIS_INPUT_ALWAYS_FAIL_ON,
    minTier: env.PRAXIS_INPUT_MIN_TIER,
    deps: env.PRAXIS_INPUT_DEPS, deep: env.PRAXIS_INPUT_DEEP, baseline: env.PRAXIS_INPUT_BASELINE,
    netNew: env.PRAXIS_INPUT_NET_NEW, failOnNew: env.PRAXIS_INPUT_FAIL_ON_NEW,
    inlineSuggestions: env.PRAXIS_INPUT_INLINE_SUGGESTIONS,
  };
  const temp = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'praxis-action-'));
  const sarif = env.PRAXIS_INPUT_SARIF === 'true' ? path.join(temp, 'results.sarif') : null;
  const root = env.GITHUB_WORKSPACE || process.cwd();
  const head = scan(inputs, root, { sarif });
  let base = null;
  if (inputs.netNew === 'true') {
    if (env.GITHUB_EVENT_NAME !== 'pull_request') throw new Error('net-new requires a pull_request event');
    const sha = env.PRAXIS_BASE_SHA || '';
    if (!/^[a-f0-9]{40,64}$/i.test(sha)) throw new Error('Invalid or missing pull request base SHA');
    const worktree = path.join(temp, 'base');
    let added = false;
    try {
      execFileSafe('git', ['fetch', '--depth', '1', 'origin', sha], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'], allowFileProtocol: true });
      execFileSafe('git', ['worktree', 'add', '--detach', worktree, sha], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
      added = true;
      base = scan(inputs, worktree, { base: true });
    } finally {
      if (added) execFileSafe('git', ['worktree', 'remove', '--force', worktree], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
    }
  }
  const gate = evaluateGate(head, base, inputs);
  const count = category => head.categories?.[category]?.findingCount || 0;
  const outputs = {
    score: head.score, grade: head.grade, findings: head.totalFindings, secrets: count('secrets'),
    vulns: count('injection') + count('auth'), cves: head.totalDepVulns,
    'sarif-file': sarif && fs.existsSync(sarif) ? sarif : '',
    'report-url': `${env.GITHUB_SERVER_URL || 'https://github.com'}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`,
    fail: gate.pass ? '0' : '1',
  };
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, Object.entries(outputs).map(([key, value]) => `${key}=${value ?? ''}`).join('\n') + '\n');
  }
  let summary = `## Praxis Security Report\n\nScore: **${head.score}/100 (${head.grade})** · Findings: **${head.totalFindings}** · CVEs: **${head.totalDepVulns}**\n\n`;
  if (gate.introduced) summary += `Net-new gate: **${gate.introduced.total}** introduced finding(s), **${gate.introduced.blocking}** at or above ${inputs.failOnNew || 'high'}.\n\n`;
  summary += gate.pass ? '**Passed** the configured security gate.\n' : '**Failed** the configured security gate.\n';
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summary);
  console.log(summary);
  if (env.PRAXIS_INPUT_COMMENT === 'true' && env.GITHUB_EVENT_NAME === 'pull_request') {
    const pr = env.PRAXIS_PR_NUMBER;
    const repository = env.GITHUB_REPOSITORY;
    if (!/^\d+$/.test(pr || '') || !/^[\w.-]+\/[\w.-]+$/.test(repository || '')) throw new Error('Invalid PR context');
    const marker = '<!-- praxis-security-report -->';
    const body = `${marker}\n${summary}\n[Scanned by Praxis](https://github.com/Ganron007/Praxis)`;
    const bodyPath = path.join(temp, 'comment.json');
    fs.writeFileSync(bodyPath, JSON.stringify({ body }));
    try {
      const comments = JSON.parse(execGh(['api', '--paginate', '--slurp', `repos/${repository}/issues/${pr}/comments`], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })).flat();
      const existing = comments.find(comment => comment.body?.includes(marker));
      const endpoint = existing ? `repos/${repository}/issues/comments/${existing.id}` : `repos/${repository}/issues/${pr}/comments`;
      execGh(['api', endpoint, '-X', existing ? 'PATCH' : 'POST', '--input', bodyPath], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch {
      console.error('::warning::Could not post Praxis PR comment. Check pull-requests: write permissions.');
    }
  }
  // FEAT-04: inline suggestions for high-confidence autofix findings on
  // in-diff lines. Independent of the summary comment; any failure here
  // degrades to a warning and never affects the gate outcome.
  if (inputs.inlineSuggestions === 'true' && env.GITHUB_EVENT_NAME === 'pull_request') {
    try {
      const prS = env.PRAXIS_PR_NUMBER;
      const repositoryS = env.GITHUB_REPOSITORY;
      const shaS = env.PRAXIS_BASE_SHA || '';
      if (!/^\d+$/.test(prS || '') || !/^[\w.-]+\/[\w.-]+$/.test(repositoryS || '') || !/^[a-f0-9]{40,64}$/i.test(shaS)) {
        console.error('::warning::Inline suggestions skipped: missing or invalid PR context.');
      } else {
        // Shallow PR checkouts may not contain the base commit locally;
        // fetch it on demand so the diff can be computed.
        try {
          execFileSafe('git', ['cat-file', '-e', `${shaS}^{commit}`], { cwd: root, stdio: 'ignore' });
        } catch {
          try { execFileSafe('git', ['fetch', '--depth', '1', 'origin', shaS], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'], allowFileProtocol: true }); } catch { /* git diff below will surface the warning path */ }
        }
        const diffText = execFileSafe('git', ['diff', '--unified=0', shaS, 'HEAD'], { cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
        const diffMap = parseDiffAddedLines(diffText);
        const rulesRaw = String(env.PRAXIS_INPUT_INLINE_SUGGESTION_RULES || '').trim();
        const allowlist = rulesRaw ? new Set(rulesRaw.split(',').map(s => s.trim()).filter(Boolean)) : null;
        const pathPrefix = inputs.path && inputs.path !== '.' ? String(inputs.path).replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '') : '';
        const lineOf = (file, line) => {
          try {
            const lines = fs.readFileSync(path.join(root, pathPrefix, file), 'utf8').split('\n');
            return lines[Number(line) - 1] ?? null;
          } catch { return null; }
        };
        const suggestions = buildInlineSuggestions(head.findings || [], diffMap, { allowlist, lineOf, pathPrefix: pathPrefix || undefined }).slice(0, 50);
        if (suggestions.length > 0) {
          const reviewPath = path.join(temp, 'review.json');
          fs.writeFileSync(reviewPath, JSON.stringify({
            event: 'COMMENT',
            body: `Praxis found ${suggestions.length} high-confidence autofix suggestion(s) in this PR (see inline comments).`,
            comments: suggestions,
          }));
          execGh(['api', `repos/${repositoryS}/pulls/${prS}/reviews`, '-X', 'POST', '--input', reviewPath], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
          console.log(`Inline suggestions posted: ${suggestions.length}`);
        }
      }
    } catch (err) {
      console.error(`::warning::Inline suggestions skipped: ${err.message}`);
    }
  }
  return gate;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runAction().catch(error => {
    console.error(`::error::${String(error.message).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`);
    process.exitCode = 1;
  });
}
