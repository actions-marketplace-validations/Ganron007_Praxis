/**
 * Watch Command
 * ==============
 *
 * Continuous file monitoring mode. Watches for file changes
 * and incrementally scans modified files.
 *
 * USAGE:
 *   npx praxis-sec watch [path]     Start watching for changes
 *   npx praxis-sec watch . --poll   Use polling (for network drives)
 */

import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import { displayPath } from '../core/paths.js';
import { execFileSafe } from '../core/safe-exec.js';
import { SKIP_DIRS, SKIP_EXTENSIONS, SKIP_FILENAMES, SECRET_PATTERNS } from '../utils/patterns.js';
import { getLightweightCodePatterns } from '../utils/lightweight-patterns.js';
import { scanFileSecrets, discoverProjectFiles } from '../core/scanner.js';
import * as output from '../utils/output.js';
import { ScoringEngine } from '../agents/scoring-engine.js';

// Agent config files to watch
const AGENT_CONFIG_PATTERNS = [
  '.cursorrules', '.windsurfrules', 'CLAUDE.md', 'AGENTS.md',
  '.github/copilot-instructions.md', '.aider.conf.yml',
  '.continue/config.json', 'openclaw.json', 'openclaw.config.json',
  'clawhub.json', 'mcp.json', '.claude/settings.json',
  '.cursor/mcp.json', '.vscode/mcp.json',
];

/**
 * Create a recursive watcher, or a polling watcher when `options.poll` is
 * set (network drives / platforms without recursive fs.watch). Polling diffs
 * mtime+size snapshots over the gitignore-aware discovered file set and
 * invokes the same `(eventType, relativeFilename)` callback contract.
 */
export function createWatcher(rootPath, options = {}, onChange) {
  if (options.poll) return createPollingWatcher(rootPath, options, onChange);
  try {
    return fs.watch(rootPath, { recursive: true }, onChange);
  } catch (err) {
    if (err && err.code === 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM') {
      output.info('Recursive watch unavailable on this platform — falling back to polling.');
      return createPollingWatcher(rootPath, options, onChange);
    }
    throw err;
  }
}

export function createPollingWatcher(rootPath, options = {}, onChange) {
  const intervalMs = options.pollInterval || 1000;
  const snapshot = new Map();
  let scanning = false;
  let closed = false;

  async function scan(first = false) {
    if (scanning || closed) return;
    scanning = true;
    try {
      const files = await discoverProjectFiles(rootPath);
      const seen = new Set();
      for (const file of files) {
        let stat;
        try { stat = fs.statSync(file); } catch { continue; }
        const rel = path.relative(rootPath, file).replace(/\\/g, '/');
        seen.add(rel);
        const sig = `${stat.mtimeMs}:${stat.size}`;
        if (!first && snapshot.get(rel) !== sig) onChange('change', rel);
        snapshot.set(rel, sig);
      }
      if (!first) {
        for (const rel of [...snapshot.keys()]) {
          if (!seen.has(rel)) {
            snapshot.delete(rel);
            onChange('rename', rel);
          }
        }
      }
    } catch {
      // Transient fs races while files are being written are normal.
    } finally {
      scanning = false;
    }
  }

  void scan(true);
  const timer = setInterval(() => { void scan(false); }, intervalMs);
  if (timer.unref) timer.unref();
  return {
    close() {
      closed = true;
      clearInterval(timer);
    },
  };
}

// Watch state persistence
const WATCH_DB_DIR = '.praxis';
const WATCH_DB_FILE = 'watch.json';

export async function watchCommand(targetPath = '.', options = {}) {
  const absolutePath = path.resolve(targetPath);

  if (!fs.existsSync(absolutePath)) {
    output.error(`Path does not exist: ${absolutePath}`);
    process.exitCode = 1;
    return;
  }

  // Status mode: print current watch state and exit
  if (options.status) {
    return showWatchStatus(absolutePath);
  }

  // Config-only watch mode
  if (options.configs) {
    return watchConfigs(absolutePath, options);
  }

  // Stateful mode: persistent LLM session (subset of deep)
  if (options.stateful) {
    return watchStateful(absolutePath, options);
  }

  // Deep mode: run full orchestrator on changes
  if (options.deep) {
    return watchDeep(absolutePath, options);
  }

  console.log();
  output.header('Praxis — Watch Mode');
  console.log();
  console.log(chalk.cyan('  Watching for file changes...'));
  console.log(chalk.gray('  Use --deep for full agent scanning, --status for current findings'));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  const allPatterns = [...SECRET_PATTERNS, ...getLightweightCodePatterns()];
  const skipDirSet = SKIP_DIRS;
  let debounceTimer = null;
  const pendingFiles = new Set();

  // Use fs.watch recursively
  try {
    const watcher = createWatcher(absolutePath, options, (eventType, filename) => { // praxis-ignore — filename from fs.watch OS event, not user input
      if (!filename) return; // praxis-ignore

      const fullPath = path.join(absolutePath, filename); // praxis-ignore API_PATH_IN_FILENAME — filename from fs.watch OS events, path.join with absolute base // praxis-ignore — filename from fs.watch, not user input
      const relPath = filename.replace(/\\/g, '/');

      // Skip directories we don't care about
      for (const skipDir of skipDirSet) {
        if (relPath.includes(`${skipDir}/`) || relPath.startsWith(`${skipDir}/`)) return;
      }

      // Skip non-code files
      const ext = path.extname(filename).toLowerCase(); // praxis-ignore — filename from fs.watch OS event
      if (SKIP_EXTENSIONS.has(ext)) return;
      if (SKIP_FILENAMES.has(path.basename(filename))) return; // praxis-ignore
      if (filename.endsWith('.min.js') || filename.endsWith('.min.css')) return;

      // Add to pending and debounce
      pendingFiles.add(fullPath);

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        const filesToScan = [...pendingFiles];
        pendingFiles.clear();
        scanChangedFiles(filesToScan, allPatterns, absolutePath);
      }, 300);
    });

    // Keep the process alive
    process.on('SIGINT', () => {
      watcher.close();
      console.log();
      output.info('Watch mode stopped.');
      process.exit(0);
    });

    // Prevent Node from exiting
    setInterval(() => {}, 1000 * 60 * 60);

  } catch (err) {
    output.error(`Watch failed: ${err.message}`);
    console.log(chalk.gray('  Try: npx praxis-sec watch . --poll'));
    process.exitCode = 1;
    return;
  }
}

function scanChangedFiles(files, patterns, rootPath) {
  const timestamp = new Date().toLocaleTimeString();
  let totalFindings = 0;

  for (const filePath of files) {
    if (!fs.existsSync(filePath)) continue;

    try {
      const stats = fs.statSync(filePath);
      if (stats.size > 1_000_000) continue;
    } catch {
      continue;
    }

    const findings = scanFileSecrets(filePath, { patterns, dedupBy: 'matched' });
    if (findings.length > 0) {
      totalFindings += findings.length;
      const relPath = path.relative(rootPath, filePath);

      for (const f of findings) {
        const sevColor = f.severity === 'critical' ? chalk.red.bold
          : f.severity === 'high' ? chalk.yellow
          : chalk.blue;

        console.log(
          chalk.gray(`  [${timestamp}] `) +
          sevColor(`[${f.severity.toUpperCase()}]`) +
          chalk.white(` ${relPath}:${f.line} `) +
          chalk.gray(f.patternName)
        );
      }
    }
  }

  if (totalFindings === 0 && files.length > 0) {
    console.log(chalk.gray(`  [${timestamp}] ${files.length} file(s) scanned — clean`));
  }
}

// =============================================================================
// CONFIG-ONLY WATCH MODE
// =============================================================================

async function watchConfigs(absolutePath, options = {}) {
  console.log();
  output.header('Praxis — Agent Config Watch');
  console.log();
  console.log(chalk.cyan('  Watching agent config files for changes...'));
  console.log(chalk.gray('  Monitors: .cursorrules, CLAUDE.md, openclaw.json, mcp.json, .claude/settings.json, ...'));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  let debounceTimer = null;
  const pendingFiles = new Set();

  try {
    const watcher = createWatcher(absolutePath, options, (eventType, filename) => {
      if (!filename) return;

      // Check if this is an agent config file
      const relPath = filename.replace(/\\/g, '/');
      const isConfig = AGENT_CONFIG_PATTERNS.some(p => relPath === p || relPath.endsWith('/' + p));
      const isGlobMatch = relPath.match(/\.cursor\/rules\/.*\.mdc$/) ||
                          relPath.match(/\.openclaw\/.*\.json$/) ||
                          relPath.match(/\.claude\/commands\/.*\.md$/) ||
                          relPath.match(/\.claude\/memory\//);

      if (!isConfig && !isGlobMatch) return;

      const fullPath = path.join(absolutePath, filename); // praxis-ignore API_PATH_IN_FILENAME — filename from fs.watch OS events, path.join with absolute base
      pendingFiles.add(fullPath);

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(async () => {
        const filesToScan = [...pendingFiles];
        pendingFiles.clear();
        await scanConfigFiles(filesToScan, absolutePath);
      }, 300);
    });

    process.on('SIGINT', () => {
      watcher.close();
      console.log();
      output.info('Config watch stopped.');
      process.exit(0);
    });

    setInterval(() => {}, 1000 * 60 * 60);

  } catch (err) {
    output.error(`Watch failed: ${err.message}`);
    process.exitCode = 1;
    return;
  }
}

// =============================================================================
// STATUS MODE
// =============================================================================

function showWatchStatus(rootPath) {
  const dbFile = path.join(rootPath, WATCH_DB_DIR, WATCH_DB_FILE);
  if (!fs.existsSync(dbFile)) {
    console.log('\n  No watch data found. Run: praxis watch . --deep\n');
    return;
  }

  try {
    const data = JSON.parse(fs.readFileSync(dbFile, 'utf-8'));
    console.log(`\n  ${chalk.cyan.bold('Praxis Watch — Status')}`);
    console.log(`  ${'─'.repeat(40)}`);
    console.log(`  Last scan:  ${data.lastScan || 'never'}`);
    console.log(`  Scans run:  ${data.scanCount || 0}`);
    console.log(`  Score:      ${data.score?.score ?? '?'}/100 ${data.score?.grade ?? ''}`);
    console.log(`  Findings:   ${data.score?.totalFindings ?? 0}`);

    if (data.agentic) {
      console.log(`  Agentic:    ${data.agentic.flagged}/${data.agentic.total} OWASP Agentic risks flagged`);
    }

    // Severity breakdown
    const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of (data.findings || [])) {
      sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;
    }
    console.log(`    Critical: ${sevCounts.critical}`);
    console.log(`    High:     ${sevCounts.high}`);
    console.log(`    Medium:   ${sevCounts.medium}`);
    console.log(`    Low:      ${sevCounts.low}\n`);
  } catch {
    console.log('\n  Failed to read watch data. File may be corrupted.\n');
  }
}

// =============================================================================
// DEEP WATCH MODE (full orchestrator)
// =============================================================================

async function watchStateful(absolutePath, options = {}) {
  const { StatefulWatcher } = await import('../agents/stateful-watcher.js');
  const { ReconAgent } = await import('../agents/recon-agent.js');

  const debounceMs = options.debounce || 2000;
  const scoringEngine = new ScoringEngine();

  console.log();
  output.header('Praxis — Stateful Watch Mode');
  console.log();
  console.log(chalk.cyan('  Persistent security session — context builds over time'));
  console.log(chalk.gray(`  Debounce: ${debounceMs}ms`));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  const watcher = StatefulWatcher.create(absolutePath, {
    provider: options.provider,
    baseUrl: options.baseUrl,
    local: options.local,
    model: options.model,
    verbose: options.verbose,
  });

  if (!watcher) {
    output.error('Stateful watch requires an LLM provider. Configure OPENAI_API_KEY (or another provider key / OPENAI_BASE_URL) in .env, or pass --provider / --local.');
    process.exitCode = 1;
    return;
  }

  // Prime session with baseline
  const reconAgent = new ReconAgent();
  console.log(chalk.gray('  Building baseline...'));
  let recon;
  try {
    const reconResult = await reconAgent.analyze({ rootPath: absolutePath });
    recon = Array.isArray(reconResult) ? {} : reconResult;
  } catch { recon = {}; }
  const files = await reconAgent.discoverFiles(absolutePath);
  await watcher.setBaseline(recon, files);
  console.log(chalk.green(`  Baseline set (${watcher.provider.name} / ${watcher.provider.model}). Watching...\n`));

  let pendingFiles = new Set();
  let debounceTimer = null;
  let allFindings = [];

  const dbDir = path.join(absolutePath, WATCH_DB_DIR);
  const dbFile = path.join(dbDir, WATCH_DB_FILE);

  const processChanges = async () => {
    const changedFiles = [...pendingFiles];
    pendingFiles.clear();
    if (changedFiles.length === 0) return;

    const timestamp = new Date().toLocaleTimeString();
    console.log(chalk.gray(`  [${timestamp}] ${changedFiles.length} file(s) changed — stateful scan...`));

    try {
      const newFindings = await watcher.analyzeChanges(changedFiles);

      if (newFindings.length === 0) {
        console.log(chalk.green(`  [${timestamp}] ✔ Clean\n`));
      } else {
        allFindings = allFindings.concat(newFindings);
        const scoreResult = scoringEngine.compute(allFindings);
        const scoreColor = scoreResult.score >= 75 ? chalk.cyan : scoreResult.score >= 50 ? chalk.yellow : chalk.red;
        console.log(`  [${timestamp}] ${chalk.white(`${newFindings.length} new finding(s)`)}: Score ${scoreColor(`${scoreResult.score}/100`)}`);
        for (const f of newFindings.filter(f => f.severity === 'critical' || f.severity === 'high')) {
          const relFile = displayPath(f.file || '', absolutePath);
          const sev = f.severity === 'critical' ? chalk.red.bold('!!') : chalk.yellow(' !');
          console.log(`    ${sev} ${f.title} — ${relFile}:${f.line}`);
        }
        console.log('');

        // Persist
        try {
          if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
          const stats = watcher.getStats();
          fs.writeFileSync(dbFile, JSON.stringify({
            mode: 'stateful',
            lastScan: new Date().toISOString(),
            scanCount: stats.scanCount,
            provider: stats.provider,
            model: stats.model,
            findings: allFindings.map(f => ({
              file: displayPath(f.file || '', absolutePath),
              line: f.line,
              severity: f.severity,
              rule: f.rule,
              title: f.title,
            })),
          }, null, 2));
        } catch { /* non-fatal */ }
      }
    } catch (err) {
      console.log(chalk.red(`  [${timestamp}] Scan error: ${err.message}\n`));
    }
  };

  try {
    const fsWatcher = createWatcher(absolutePath, options, (eventType, filename) => {
      if (!filename) return;
      const relPath = filename.replace(/\\/g, '/');
      for (const skipDir of SKIP_DIRS) {
        if (relPath.includes(`${skipDir}/`)) return;
      }
      const ext = path.extname(filename).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) return;
      if (SKIP_FILENAMES.has(path.basename(filename))) return;
      if (filename.endsWith('.min.js') || filename.endsWith('.min.css')) return;

      const fullPath = path.join(absolutePath, filename); // praxis-ignore API_PATH_IN_FILENAME — filename from fs.watch OS events, path.join with absolute base
      if (!fs.existsSync(fullPath)) return;

      pendingFiles.add(fullPath);
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(processChanges, debounceMs);
    });

    process.on('SIGINT', () => {
      fsWatcher.close();
      const stats = watcher.getStats();
      console.log(`\n  Stateful watch stopped. ${stats.scanCount} scan(s), ${allFindings.length} total finding(s).\n`);
      process.exit(0);
    });

    setInterval(() => {}, 1000 * 60 * 60);
  } catch (err) {
    output.error(`Stateful watch failed: ${err.message}`);
    process.exitCode = 1;
    return;
  }
}

// ── Extracted deep-scan phase (CODE-01 decomposition; verbatim move) ──────────
async function runDeepScan({ absolutePath, files, scanCount, scoringEngine, dbDir, threshold, slackWebhook, prComments, timestamp }) {
  const { buildOrchestratorAsync } = await import('../agents/index.js');
  const dbFile = path.join(dbDir, WATCH_DB_FILE);
    try {
      const orchestrator = await buildOrchestratorAsync(absolutePath, { quiet: true });
      const { findings } = await orchestrator.runAll(absolutePath, {
        quiet: true,
        changedFiles: files,
        incremental: true,
      });
      const scoreResult = scoringEngine.compute(findings);

      // Persist results
      try {
        if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
        fs.writeFileSync(dbFile, JSON.stringify({
          lastScan: new Date().toISOString(),
          scanCount,
          score: {
            score: scoreResult.score,
            grade: scoreResult.grade?.letter,
            totalFindings: scoreResult.totalFindings,
          },
          agentic: scoreResult.agenticSummary
            ? { flagged: scoreResult.agenticSummary.flagged, total: scoreResult.agenticSummary.total }
            : null,
          findings: findings.map(f => ({
            file: displayPath(f.file || '', absolutePath),
            line: f.line,
            severity: f.severity,
            rule: f.rule,
            title: f.title,
            agenticRisk: f.agenticRisk || null,
          })),
        }, null, 2));
      } catch { /* non-fatal */ }

      // Output
      const criticals = findings.filter(f => f.severity === 'critical').length;
      const highs = findings.filter(f => f.severity === 'high').length;

      if (findings.length === 0) {
        console.log(chalk.green(`  [${timestamp}] ✔ Clean — Score: ${scoreResult.score}/100 ${scoreResult.grade?.letter}\n`));
      } else {
        const scoreColor = scoreResult.score >= 75 ? chalk.cyan : scoreResult.score >= 50 ? chalk.yellow : chalk.red;
        console.log(`  [${timestamp}] ${chalk.white(`${findings.length} finding(s)`)}: ${criticals ? chalk.red.bold(`${criticals} critical`) : ''}${criticals && highs ? ', ' : ''}${highs ? chalk.yellow(`${highs} high`) : ''}. Score: ${scoreColor(`${scoreResult.score}/100 ${scoreResult.grade?.letter}`)}`);

        for (const f of findings.filter(f => f.severity === 'critical' || f.severity === 'high')) {
          const relFile = displayPath(f.file || '', absolutePath);
          const sev = f.severity === 'critical' ? chalk.red.bold('!!') : chalk.yellow(' !');
          const agentic = f.agenticRisk ? chalk.gray(` [${f.agenticRisk.id}]`) : '';
          console.log(`    ${sev} ${f.title} — ${relFile}:${f.line}${agentic}`);
        }
        console.log('');
      }

      if (threshold && scoreResult.score < threshold) {
        console.log(chalk.red.bold(`  ⚠ Score ${scoreResult.score} below threshold ${threshold}\n`));
      }

      // ── Slack Notification ──────────────────────────────────────────────
      if (slackWebhook && findings.length > 0) {
        await postSlackAlert(slackWebhook, findings, scoreResult, absolutePath).catch(() => {});
      }

      // ── GitHub PR Inline Comments ────────────────────────────────────────
      if (prComments && findings.length > 0) {
        await postPRComments(findings, absolutePath).catch(() => {});
      }
    } catch (err) {
      console.log(chalk.red(`  [${timestamp}] Scan error: ${err.message}\n`));
    }
}

async function watchDeep(absolutePath, options = {}) {
  const { ReconAgent } = await import('../agents/recon-agent.js');

  const debounceMs    = Number(options.debounce) > 0 ? Number(options.debounce) : 1500;
  const threshold     = Number(options.threshold) > 0 ? Number(options.threshold) : null;
  const slackWebhook  = (typeof options.slack === 'string' ? options.slack : null) || process.env.PRAXIS_SLACK_WEBHOOK || null;
  const prComments    = Boolean(options.prComment);
  const scoringEngine = new ScoringEngine();

  console.log();
  output.header('Praxis — Deep Watch Mode');
  console.log();
  console.log(chalk.cyan('  Running full agent scans on file changes'));
  console.log(chalk.gray(`  Debounce: ${debounceMs}ms`));
  if (threshold)   console.log(chalk.gray(`  Threshold: ${threshold}/100`));
  if (slackWebhook) console.log(chalk.gray('  Slack:     notifications enabled'));
  if (prComments)  console.log(chalk.gray('  PR:        inline comments enabled (requires gh CLI)'));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  // Initial recon
  const reconAgent = new ReconAgent();
  console.log(chalk.gray('  Running initial recon...'));
  try {
    await reconAgent.analyze({ rootPath: absolutePath });
  } catch { /* ignore */ }
  console.log(chalk.gray('  Recon complete. Watching...\n'));

  let pendingFiles = new Set();
  let debounceTimer = null;
  let scanCount = 0;

  const dbDir = path.join(absolutePath, WATCH_DB_DIR);

  const processChanges = async () => {
    const files = [...pendingFiles];
    pendingFiles.clear();
    if (files.length === 0) return;

    scanCount++;
    const timestamp = new Date().toLocaleTimeString();
    console.log(chalk.gray(`  [${timestamp}] ${files.length} file(s) changed — deep scanning...`));

    await runDeepScan({ absolutePath, files, scanCount, scoringEngine, dbDir, threshold, slackWebhook, prComments, timestamp });
  };

  try {
    const watcher = createWatcher(absolutePath, options, (eventType, filename) => {
      if (!filename) return;

      // Skip non-scannable
      const relPath = filename.replace(/\\/g, '/');
      for (const skipDir of SKIP_DIRS) {
        if (relPath.includes(`${skipDir}/`)) return;
      }
      const ext = path.extname(filename).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) return;
      if (SKIP_FILENAMES.has(path.basename(filename))) return;
      if (filename.endsWith('.min.js') || filename.endsWith('.min.css')) return;

      const fullPath = path.join(absolutePath, filename); // praxis-ignore API_PATH_IN_FILENAME — filename from fs.watch OS events, path.join with absolute base
      if (!fs.existsSync(fullPath)) return;

      pendingFiles.add(fullPath);
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(processChanges, debounceMs);
    });

    process.on('SIGINT', () => {
      watcher.close();
      console.log(`\n  Watch stopped. ${scanCount} scan(s) completed.\n`);
      process.exit(0);
    });

    setInterval(() => {}, 1000 * 60 * 60);
  } catch (err) {
    output.error(`Watch failed: ${err.message}`);
    process.exitCode = 1;
    return;
  }
}

// =============================================================================
// SLACK NOTIFICATIONS
// =============================================================================

/**
 * Post a security alert to a Slack webhook.
 * Webhook URL can be set via --slack or PRAXIS_SLACK_WEBHOOK env var.
 */
async function postSlackAlert(webhookUrl, findings, scoreResult, rootPath) {
  const repoName  = path.basename(rootPath);
  const criticals = findings.filter(f => f.severity === 'critical').length;
  const highs     = findings.filter(f => f.severity === 'high').length;

  const color = criticals > 0 ? 'danger' : highs > 0 ? 'warning' : 'good';
  const emoji = criticals > 0 ? ':rotating_light:' : highs > 0 ? ':warning:' : ':shield:';

  const topFindings = findings
    .filter(f => f.severity === 'critical' || f.severity === 'high')
    .slice(0, 5)
    .map(f => `• *${f.severity.toUpperCase()}* ${f.title} — \`${f.file ? path.basename(f.file) : '?'}${f.line ? `:${f.line}` : ''}\``)
    .join('\n');

  const payload = {
    attachments: [{
      color,
      fallback: `Praxis: ${findings.length} security finding(s) in ${repoName}`,
      title:    `${emoji} Praxis — Security Alert`,
      text:     `*${repoName}* — Score: *${scoreResult.score ?? '?'}/100* — ${findings.length} finding(s) (${criticals} critical, ${highs} high)`,
      fields:   topFindings ? [{ title: 'Top Findings', value: topFindings, short: false }] : [],
      footer:   'praxis watch --deep',
      ts:       Math.floor(Date.now() / 1000),
    }],
  };

  const res = await fetch(webhookUrl, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify(payload),
    signal:  AbortSignal.timeout(10000),
  });

  if (!res.ok) {
    console.log(chalk.yellow(`  [Slack] Notification failed: HTTP ${res.status}`));
  }
}

// =============================================================================
// GITHUB PR INLINE COMMENTS
// =============================================================================

/**
 * Post inline security comments to the currently open PR (if any).
 * Requires `gh` CLI to be installed and authenticated.
 *
 * Posts a review comment for each critical/high finding in a changed file.
 */
async function postPRComments(findings, rootPath) {
  // Check if gh is available
  try {
    execFileSafe('gh', ['--version'], { stdio: 'pipe' });
  } catch {
    console.log(chalk.gray('  [PR] gh CLI not found — skipping PR comments'));
    return;
  }

  // Get current PR number
  let prNumber;
  try {
    const prJson = execFileSafe('gh', ['pr', 'view', '--json', 'number'], {
      cwd: rootPath, encoding: 'utf-8', stdio: 'pipe',
    });
    prNumber = JSON.parse(prJson).number;
  } catch {
    return; // No open PR on this branch
  }

  // Get current commit SHA
  let sha;
  try {
    sha = execFileSafe('git', ['rev-parse', 'HEAD'], {
      cwd: rootPath, encoding: 'utf-8', stdio: 'pipe',
    }).trim();
  } catch {
    return;
  }

  const criticalOrHigh = findings.filter(f =>
    (f.severity === 'critical' || f.severity === 'high') && f.file && f.line
  ).slice(0, 10); // Max 10 comments per scan

  for (const f of criticalOrHigh) {
    const relFile = displayPath(f.file, rootPath);
    const body = [
      `**Praxis — ${f.severity.toUpperCase()} finding**`,
      '',
      `**${f.title}**`,
      f.description || '',
      '',
      f.remediation ? `**Fix:** ${f.remediation}` : '',
      '',
      `_[${f.rule}] — detected by praxis watch_`,
    ].filter(l => l !== undefined).join('\n');

    try {
      execFileSafe('gh', [
        'api',
        `repos/{owner}/{repo}/pulls/${prNumber}/comments`,
        '--method', 'POST',
        '--field', `body=${body}`,
        '--field', `commit_id=${sha}`,
        '--field', `path=${relFile}`,
        '--field', `line=${f.line}`,
        '--field', 'side=RIGHT',
      ], { cwd: rootPath, stdio: 'pipe' });
    } catch { /* individual comment failure is non-fatal */ }
  }

  if (criticalOrHigh.length > 0) {
    console.log(chalk.gray(`  [PR #${prNumber}] Posted ${criticalOrHigh.length} inline comment(s)`));
  }
}

// =============================================================================
// CONFIG WATCH — scanConfigFiles
// =============================================================================

async function scanConfigFiles(files, rootPath) {
  // Dynamic import to avoid circular dependency
  const { AgentConfigScanner } = await import('../agents/agent-config-scanner.js');
  const { MCPSecurityAgent } = await import('../agents/mcp-security-agent.js');

  const timestamp = new Date().toLocaleTimeString();
  const scanner = new AgentConfigScanner();
  const mcpScanner = new MCPSecurityAgent();

  for (const filePath of files) {
    if (!fs.existsSync(filePath)) {
      console.log(chalk.gray(`  [${timestamp}] ${path.relative(rootPath, filePath)} — deleted`));
      continue;
    }

    const relPath = path.relative(rootPath, filePath).replace(/\\/g, '/');
    console.log(chalk.cyan(`  [${timestamp}] Changed: ${relPath}`));

    // Git blame (best-effort)
    try {
      const blame = execFileSafe('git', ['log', '-1', '--format=%an (%ar)', '--', filePath], { cwd: rootPath, encoding: 'utf-8', timeout: 5000 }).trim();
      if (blame) console.log(chalk.gray(`    Last modified by: ${blame}`));
    } catch { /* not a git repo or git not available */ }

    // Run agent config scanner
    const context = { rootPath, files: [] };
    const [configFindings, mcpFindings] = await Promise.all([
      scanner.analyze(context),
      mcpScanner.analyze(context),
    ]);

    const findings = [...configFindings, ...mcpFindings].filter(f =>
      f.file && path.resolve(f.file) === path.resolve(filePath)
    );

    if (findings.length > 0) {
      for (const f of findings) {
        const sevColor = f.severity === 'critical' ? chalk.red.bold
          : f.severity === 'high' ? chalk.yellow
          : chalk.blue;
        console.log(`    ${sevColor(`[${f.severity.toUpperCase()}]`)} ${f.title || f.rule}`);
      }
    } else {
      console.log(chalk.green('    ✔ Clean'));
    }
    console.log();
  }
}
