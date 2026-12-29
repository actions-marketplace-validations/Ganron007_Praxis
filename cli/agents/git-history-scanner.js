/**
 * GitHistoryScanner Agent
 * ========================
 *
 * Scans git commit history for secrets that were committed
 * and later removed but remain in repository history.
 * These are the most dangerous secrets — developers think
 * they're deleted but they're still accessible.
 */

import { execFileSafe, spawnSafe } from '../core/safe-exec.js';
import path from 'path';
import { createHash } from 'crypto';
import { BaseAgent, createFinding } from './base-agent.js';
import { SECRET_PATTERNS, TEST_FILE_PATTERNS } from '../utils/patterns.js';
import { isPraxisIgnored } from '../core/scanner.js';
import { isDocumentedSecretExample } from '../utils/entropy.js';

// Compile a fast combined regex from all secret patterns
const FAST_SECRET_PATTERNS = SECRET_PATTERNS.map(p => ({
  rule: p.rule,
  title: p.title,
  regex: p.regex,
  severity: p.severity,
}));

// PERF-01: generated/bulk artifacts are excluded at the Git pathspec layer so
// `git log -p` never even emits them (SecGPT's last-50 diff was 50 MB, ~86%
// committed tokenizer.json copies). `.jsonl` data dumps are NOT pathspec-
// excluded here — a real historical secret can live in one — they get a
// per-file added-line budget instead (see JSONL_MAX_ADDED_LINES).
export const GIT_HISTORY_PATHSPEC_EXCLUDES = [
  ':(exclude)*tokenizer.json',
  ':(exclude)*.lock',
  ':(exclude)*package-lock.json',
  ':(exclude)*yarn.lock',
  ':(exclude)*pnpm-lock.yaml',
  ':(exclude)*.min.js',
  ':(exclude)*.map',
];

export const GENERATED_HISTORY_PATH_RE = /(?:^|\/)tokenizer\.json$|\.lock$|(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$|\.min\.js$|\.map$/i;

export function isGeneratedHistoryPath(relPath) {
  return GENERATED_HISTORY_PATH_RE.test(String(relPath || '').replace(/\\/g, '/'));
}

/** Per-file added-line budget for generated `.jsonl` dumps (latching skip). */
export const JSONL_MAX_ADDED_LINES = 5000;

// PERF-01 anchor prefilter: every SECRET_PATTERN requires at least one of —
// a provider literal prefix, a vendor keyword, a generic assignment keyword
// (`api_key=`/`password=`/…), a credential-bearing URL shape, or a long
// opaque token. Lines matching none of these cannot match any pattern, so
// the 107-pattern fan-out is skipped (zero recall loss; parity-tested).
export const SECRET_ANCHOR_RE = /(?:AKIA|ghp_|gho_|ghu_|ghs_|github_pat_|sk-[A-Za-z0-9][A-Za-z0-9_-]{14,}|sk_live|sk_test|pk_live|pk_test|rk_(?:live|test)|pscale_|dp\.st\.|hvs\.|r8_|hf_|pplx-|gsk_|xox[baprs]-|hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|SG\.|AIza|eyJ|libsql:\/\/|postgres(?:ql)?:\/\/|mongodb(?:\+srv)?(?:\/\/|:)|mysql:\/\/|redis:\/\/|\.convex\.cloud|\.turso\.io|\.neon\.tech|\.mongodb\.net|\.auth0\.com|ingest\.sentry\.io|vercel_|npm_|dop_v1_|FlyV1|nfp_|whsec_|shpat_|shpca_|shpss_|lin_api_|secret_|figd_|xai-|tvly-|csk-|pcsk_|esecret_|EAAAl|sq0[a-z]tp-|CCIPAT_|sntrys_|phc_|NRAK-|qstash_|sdk-[a-f0-9]{8}-|access_token\$|DefaultEndpointsProtocol=|PRIVATE[_-]?KEY\s*[:=]|-----BEGIN|service_account|Bearer\s|Basic\s|cohere|mistral|together|postmark|railway|cloudflare|elevenlabs|paddle|pusher|ably|algolia|datadog|deepseek|voyage|fireworks|squeezy|terraform|okta|supabase|cloudinary|heroku|aws_secret|aws_session_token|client_secret|access_token|api[_-]?key["']?\s*[:=]|apikey["']?\s*[:=]|secret["']?\s*[:=]|password|passwd|credential|\d{8,10}:[A-Za-z0-9_-]{20,}|\b[A-Za-z0-9_\-+/=]{32,}|[\w-]{20,}\.[\w-]{6,}\.[\w-]{20,})/i;

/** Git log argv for the history scan (exported for deterministic tests). */
export function buildGitLogArgs(rootPath, { maxCommits = 50, since = null } = {}) {
  const args = [
    '-C', rootPath, 'log', '--all',
    '--no-ext-diff', '--no-textconv',
    '--diff-filter=AM',
    '-p', '--no-color',
    `--max-count=${parseInt(maxCommits, 10)}`,
  ];
  if (since) args.push(`--since=${since}`);
  args.push('--', ':*', ...GIT_HISTORY_PATHSPEC_EXCLUDES);
  return args;
}

export class GitHistoryScanner extends BaseAgent {
  constructor() {
    super('GitHistoryScanner', 'Scan git history for leaked secrets', 'history');
    // PERF-01: this agent legitimately needs longer than the 30s default
    // agent budget on large repos. The orchestrator raises (never lowers)
    // its budget to this value and aligns it with options.timeout.
    this.timeoutMs = 60000;
  }

  async analyze(context) {
    const { rootPath, options } = context;
    const findings = [];
    const seen = new Set();

    if (context.signal?.aborted) {
      throw new Error('GitHistoryScanner incomplete: aborted before start');
    }

    // Check if this is a git repository
    if (!this.isGitRepo(rootPath)) return [];

    // DES-08 follow-up: honor .praxisignore for diff paths, same as the
    // current-tree scanner — ignored trees (e.g. test fixtures with fake
    // secrets) must not resurface as history findings.
    const ignorePatterns = this._loadIgnorePatterns(rootPath);

    try {
      // Get recent commits (default: last 50, configurable)
      const maxCommits = options?.maxCommits || 50;
      const since = options?.since || null;

      const gitArgs = buildGitLogArgs(rootPath, { maxCommits, since });

      // Stream git log line-by-line so multi-megabyte commit diffs (e.g. ML datasets)
      // never fail with spawnSync ENOBUFS.
      let currentFile = '';
      let currentCommit = '';
      let currentDate = '';
      // PERF-01: per-file skip decision computed ONCE at the `diff --git`
      // header (generated artifact / .praxisignore / test file), plus a
      // latching added-line budget for generated .jsonl dumps. Previously
      // isPraxisIgnored ran on every added line of every file.
      let currentFileSkipped = false;
      let currentFileAddedLines = 0;
      const decideFileSkip = (rel) => {
        if (!rel) return false;
        if (isGeneratedHistoryPath(rel)) return true;
        if (ignorePatterns.length && isPraxisIgnored(path.join(rootPath, rel), rootPath, ignorePatterns)) return true;
        if (options?.excludeTests && TEST_FILE_PATTERNS.some(p => p.test(rel))) return true;
        return false;
      };

      const processLine = async (line) => {
        if (line.startsWith('commit ')) {
          currentCommit = line.slice(7, 17);
        }
        if (line.startsWith('Date:')) {
          currentDate = line.slice(5).trim();
        }
        if (line.startsWith('diff --git ')) {
          const match = line.match(/diff --git a\/(.+) b\//);
          if (match) {
            currentFile = match[1];
            currentFileSkipped = decideFileSkip(currentFile);
            currentFileAddedLines = 0;
          }
        }

        if (!line.startsWith('+') || line.startsWith('+++')) return;
        if (line.length > 8192) return;
        if (currentFileSkipped) return;
        if (/\.jsonl$/i.test(currentFile)) {
          currentFileAddedLines++;
          if (currentFileAddedLines > JSONL_MAX_ADDED_LINES) {
            currentFileSkipped = true; // latch for the rest of this file
            return;
          }
        }

        const addedLine = line.slice(1);
        if (!SECRET_ANCHOR_RE.test(addedLine)) return;
        for (const p of FAST_SECRET_PATTERNS) {
          p.regex.lastIndex = 0;
          let match;
          while ((match = p.regex.exec(addedLine)) !== null) {
            if (isDocumentedSecretExample(p.rule, match[0])) continue;
            const key = `${p.rule}:${createHash('sha256').update(match[0]).digest('hex')}`;
            if (seen.has(key)) continue;
            seen.add(key);
            const stillExists = await this.existsInWorkingTree(rootPath, match[0], { signal });

            findings.push(createFinding({
              file: path.join(rootPath, currentFile),
              line: 0,
              severity: stillExists ? p.severity : this.elevateSeverity(p.severity),
              category: 'history',
              rule: 'GIT_HISTORY_SECRET',
              title: `Historical Secret: ${p.title}`, // praxis-ignore AGENT_LOG_SECRET_KV — title template of a finding this scanner emits, not an agent definition
              description: stillExists
                ? `Secret found in current code AND in git history (commit ${currentCommit}).`
                : `Secret was removed from code but still exists in git history (commit ${currentCommit}, ${currentDate}). Anyone with repo access can retrieve it.`,
              matched: this.maskSecret(match[0]),
              cwe: 'CWE-798',
              owasp: 'A04:2025',
              confidence: 'high',
              evidenceTier: 'proven',
              fix: stillExists
                ? 'Remove from code, rotate the credential, then clean git history with BFG or git filter-repo'
                : 'Rotate this credential immediately, then clean history: npx bfg --replace-text passwords.txt',
            }));
          }
        }
      };

      // PERF-01: aligned budget — the scanner's internal deadline derives
      // from the same budget the orchestrator grants this agent
      // (max(options.timeout, this.timeoutMs)); an orchestrator
      // AbortSignal kills the git child immediately instead of orphaning it.
      const signal = context.signal || null;
      if (signal?.aborted) {
        throw new Error('Git history scan aborted before start');
      }
      const budgetMs = Math.max(this.timeoutMs || 60000, Number(options?.timeout) || 0);

      await new Promise((resolve, reject) => {
        const child = spawnSafe('git', gitArgs, {
          cwd: rootPath,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let remainder = '';
        let stderr = '';
        let timedOut = false;
        let lineChain = Promise.resolve();
        const queueLine = (line) => {
          lineChain = lineChain.then(() => processLine(line));
          lineChain.catch(err => {
            clearTimeout(timer);
            reject(err);
          });
        };
        const onAbort = () => {
          timedOut = true;
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        };
        signal?.addEventListener?.('abort', onAbort, { once: true });
        const timer = setTimeout(() => {
          timedOut = true;
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        }, budgetMs);

        child.stdout.setEncoding('utf8');
        child.stdout.on('data', (chunk) => {
          const combined = remainder + chunk;
          const parts = combined.split('\n');
          remainder = parts.pop() ?? '';
          for (const line of parts) queueLine(line);
        });
        child.stderr.setEncoding('utf8');
        child.stderr.on('data', (chunk) => {
          if (stderr.length < 4096) stderr += chunk;
        });
        child.on('error', (err) => {
          clearTimeout(timer);
          signal?.removeEventListener?.('abort', onAbort);
          reject(new Error(`Git history scan failed: ${err.message}`));
        });
        child.on('close', async (code) => {
          clearTimeout(timer);
          signal?.removeEventListener?.('abort', onAbort);
          try { await lineChain; } catch (err) { reject(err); return; }
          if (remainder) await processLine(remainder);
          if (timedOut) {
            reject(new Error(`Git history scan failed: timed out after ${Math.round(budgetMs / 1000)}s`));
          } else if (code !== 0) {
            reject(new Error(`Git history scan failed: git exited ${code}${stderr ? `: ${stderr.trim().slice(0, 200)}` : ''}`));
          } else {
            resolve();
          }
        });
      });

      return findings;

    } catch (err) {
      // Let the orchestrator mark this scanner incomplete instead of clean.
      throw new Error(`GitHistoryScanner incomplete: ${err.message}`, { cause: err });
    }
  }

  isGitRepo(dir) {
    try {
      execFileSafe('git', ['rev-parse', '--is-inside-work-tree'], { cwd: dir, stdio: 'pipe' });
      return true;
    } catch (err) {
      const detail = `${err.stderr || ''} ${err.message || ''}`;
      if (/not a git repository/i.test(detail)) return false;
      throw new Error(`GitHistoryScanner incomplete: cannot inspect repository: ${detail}`, { cause: err });
    }
  }

  async existsInWorkingTree(rootPath, secret, { signal } = {}) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) { reject(new Error('aborted')); return; }
      const child = spawnSafe('git', [
        '-C', rootPath, 'grep', '-F', '-l', '-f', '-', '--', '.',
      ], {
        cwd: rootPath,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      let settled = false;
      const finish = (err, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        if (err) reject(err); else resolve(value);
      };
      const onAbort = () => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        finish(new Error('working-tree grep aborted'));
      };
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        finish(new Error('working-tree grep timed out'));
      }, 5000);
      signal?.addEventListener?.('abort', onAbort, { once: true });
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', chunk => { if (stdout.length < 1024 * 1024) stdout += chunk; });
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', chunk => { if (stderr.length < 4096) stderr += chunk; });
      child.on('error', err => finish(err));
      child.on('close', code => {
        if (code === 0) finish(null, stdout.trim().length > 0);
        else if (code === 1) finish(null, false);
        else finish(new Error(`working-tree grep failed (${code}): ${stderr.trim().slice(0, 200)}`));
      });
      child.stdin.on('error', () => { /* process error/close handles this */ });
      child.stdin.end(`${secret}\n`);
    });
  }

  elevateSeverity(sev) {
    // Secrets in history-only are MORE dangerous (developer thinks they're gone)
    if (sev === 'medium') return 'high';
    if (sev === 'high') return 'critical';
    return sev;
  }

  maskSecret(secret) {
    return `${String(secret || '').slice(0, 3)}***`;
  }
}

export default GitHistoryScanner;
