/**
 * Scan Command
 * ============
 *
 * Scans a directory for leaked secrets using pattern matching + entropy scoring.
 *
 * USAGE:
 *   praxis scan [path]            Scan specified path (default: current directory)
 *   praxis scan . -v              Verbose mode (show files being scanned)
 *   praxis scan . --json          Output as JSON (for CI integration)
 *   praxis scan . --include-tests Also scan test files (excluded by default)
 *
 * SUPPRESSING FALSE POSITIVES:
 *   Add  # praxis-ignore  as a comment on the same line to suppress a finding.
 *   Create a .praxisignore file (same syntax as .gitignore) to exclude paths.
 *
 * EXIT CODES:
 *   0 - No secrets found
 *   1 - Secrets found (or error)
 */

import fs from 'fs';
import path from 'path';
import { renderFindingsSARIF } from '../core/output/sarif.js';
import { discoverProjectFiles, scanFileSecrets, loadPraxisIgnore } from '../core/scanner.js';
import ora from 'ora';
import chalk from 'chalk';
import {
  SECRET_PATTERNS,
} from '../utils/patterns.js';
import { getLightweightCodePatterns } from '../utils/lightweight-patterns.js';
import * as output from '../utils/output.js';
import { CacheManager } from '../utils/cache-manager.js';
import { isGitUrl, cloneGitRepo } from '../core/git-clone.js';
import { displayPath } from '../core/paths.js';
import { validateDir } from '../core/fs.js';
import { resolveScanDirs } from '../core/results-dir.js';
import { redactFinding } from '../core/output/redact.js';

// =============================================================================
// CUSTOM PATTERNS (.praxis.json)
// =============================================================================

/**
 * Load custom patterns from .praxis.json in the project root.
 *
 * Format:
 *   {
 *     "patterns": [
 *       {
 *         "name": "My Internal Key",
 *         "pattern": "MYAPP_[A-Z0-9]{32}",
 *         "severity": "high",
 *         "description": "Internal API key for myapp services."
 *       }
 *     ]
 *   }
 */
function loadCustomPatterns(rootPath) {
  const configPath = path.join(rootPath, '.praxis.json');
  if (!fs.existsSync(configPath)) return [];

  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    if (!Array.isArray(config.patterns)) return [];

    // The .praxis.json config shape ({name, pattern: string}) is a user-facing
    // file format and stays as-is; entries are canonicalized at this boundary.
    return config.patterns
      .filter(p => p.name && p.pattern)
      .map(p => ({
        rule: `[custom] ${p.name}`,
        title: `[custom] ${p.name}`,
        regex: new RegExp(p.pattern, 'g'),
        severity: p.severity || 'high',
        description: p.description || `Custom pattern: ${p.name}`,
        custom: true,
      }));
  } catch (err) {
    output.warning(`.praxis.json parse error: ${err.message}`);
    return [];
  }
}

// =============================================================================
// MAIN SCAN FUNCTION
// =============================================================================

export async function scanCommand(targetPath = '.', options = {}) {
  const machineOutput = !!(options.json || options.sarif);
  let gitClone = null;
  let effectivePath = targetPath;

  if (isGitUrl(targetPath)) {
    const gitSpinner = machineOutput ? null : ora({ text: chalk.cyan(`Cloning remote Git repository: ${targetPath}...`), color: 'cyan' }).start();
    try {
      gitClone = cloneGitRepo(targetPath, {
        branch: options.branch,
        depth: options.depth,
        gitToken: options.gitToken,
        submodules: options.submodules,
      });
      effectivePath = gitClone.tempDir;
      if (gitSpinner) gitSpinner.succeed(chalk.green(`Cloned ${gitClone.repoName} (${gitClone.displayUrl})`));
    } catch (err) {
      if (gitSpinner) gitSpinner.fail(chalk.red(err.message));
      else console.error(err.message);
      process.exitCode = 1;
      return;
    }
  }

  const cleanup = () => {
    if (gitClone && !options.keepClone) {
      gitClone.cleanup();
    }
  };

  const absolutePath = validateDir(effectivePath, { exitOnMissing: false });

  // Validate path exists
  if (!absolutePath) {
    cleanup();
    console.error('Secret scans require an existing directory.');
    process.exitCode = 1;
    return;
  }

  // Load .praxisignore patterns
  const ignorePatterns = loadIgnoreFile(absolutePath);

  // Load custom patterns from .praxis.json
  const customPatterns = loadCustomPatterns(absolutePath);
  const allPatterns = [...SECRET_PATTERNS, ...getLightweightCodePatterns(), ...customPatterns];

  let scanDirs;
  try {
    scanDirs = resolveScanDirs(absolutePath, options.outDir || options.resultsDir || null);
  } catch (err) {
    cleanup();
    console.error(err.message);
    process.exitCode = 1;
    return;
  }
  const { stateDir, reportsDir } = scanDirs;

  if (customPatterns.length > 0 && options.verbose && !machineOutput) {
    output.info(`Loaded ${customPatterns.length} custom pattern(s) from .praxis.json`);
  }

  // Start spinner
  const spinner = machineOutput ? null : ora({
    text: 'Scanning for secrets and vulnerabilities...',
    color: 'cyan'
  }).start();

  try {
    // Find all files
    const files = await findFiles(absolutePath, ignorePatterns, options);

    // Cache: determine which files changed
    const useCache = options.cache !== false;
    const cache = new CacheManager(absolutePath, { stateDir });
    const cacheData = useCache ? cache.load() : null;
    let filesToScan = files;
    let cacheDiff = null;
    const cachedResults = [];

    if (cacheData) {
      cacheDiff = cache.diff(files);
      filesToScan = cacheDiff.changedFiles;

      // Group cached findings by file
      const cachedByFile = {};
      for (const f of cacheDiff.cachedFindings) {
        if (!cachedByFile[f.file]) cachedByFile[f.file] = [];
        cachedByFile[f.file].push({
          line: f.line,
          column: f.column,
          matched: f.matched,
          patternName: f.rule || f.title,
          severity: f.severity,
          confidence: f.confidence,
          description: f.description,
          category: f.category,
        });
      }
      for (const [file, findings] of Object.entries(cachedByFile)) {
        cachedResults.push({ file, findings });
      }
    }

    const cacheNote = cacheDiff && filesToScan.length < files.length
      ? ` (${filesToScan.length} changed, ${cacheDiff.unchangedCount} cached)`
      : '';
    if (spinner) spinner.text = `Scanning ${filesToScan.length} files${cacheNote}...`;

    // Scan each file
    const results = [];
    let scannedCount = 0;

    for (const file of filesToScan) {
      const findings = await scanFile(file, allPatterns);
      if (findings.length > 0) {
        results.push({ file, findings });
      }

      scannedCount++;
      if (options.verbose && spinner) {
        spinner.text = `Scanned ${scannedCount}/${filesToScan.length}: ${path.relative(absolutePath, file)}`;
      }
    }

    // Merge with cached results
    const allResults = [...results, ...cachedResults];

    // Save cache
    if (useCache) {
      try {
        const allFindings = [];
        for (const { file, findings } of allResults) {
          for (const f of findings) {
            allFindings.push({
              file,
              line: f.line,
              column: f.column,
              severity: f.severity,
              category: f.category || 'secrets',
              rule: f.patternName,
              title: f.patternName,
              description: f.description,
              matched: f.matched,
              confidence: f.confidence,
            });
          }
        }
        cache.save(files, allFindings, null, null);
      } catch {
        // Silent
      }
    }

    if (spinner) spinner.stop();

    if (!machineOutput || options.outDir || options.resultsDir) {
      try {
        fs.mkdirSync(reportsDir, { recursive: true });
        const redactedResults = allResults.map(({ file, findings }) => ({
          file: displayPath(file, absolutePath),
          findings: findings.map(f => redactFinding(f)),
        }));
        fs.writeFileSync(
          path.join(reportsDir, 'secrets-report.json'),
          JSON.stringify({ filesScanned: files.length, results: redactedResults, scannedAt: new Date().toISOString() }, null, 2),
          'utf8'
        );
      } catch { /* non-fatal */ }
    }

    // Output results
    if (options.sarif) {
      console.log(renderSARIF(allResults, absolutePath));
    } else if (options.json) {
      outputJSON(allResults, files.length, absolutePath);
    } else {
      outputPretty(allResults, files.length, absolutePath);
    }

    // Exit with appropriate code
    cleanup();
    const hasFindings = allResults.length > 0;
    process.exitCode = hasFindings ? 1 : 0;
    return;

  } catch (err) {
    cleanup();
    if (spinner) spinner.fail('Scan failed');
    if (machineOutput) console.error(err.message);
    else output.error(err.message);
    process.exitCode = 1;
    return;
  }
}

// =============================================================================
// .PRAXISIGNORE LOADING
// =============================================================================

/**
 * Load ignore patterns from .praxisignore file.
 * Same syntax as .gitignore — glob patterns, one per line, # for comments.
 */
function loadIgnoreFile(rootPath) {
  return loadPraxisIgnore(rootPath);
}

async function findFiles(rootPath, ignorePatterns, options = {}) {
  return discoverProjectFiles(rootPath, {
    includeTests: !!options.includeTests,
    ignorePatterns,
  });
}

async function scanFile(filePath, patterns = SECRET_PATTERNS) {
  return scanFileSecrets(filePath, { patterns, dedupBy: 'matched' });
}

// =============================================================================
// OUTPUT FORMATTING
// =============================================================================

function outputPretty(results, filesScanned, rootPath) {
  // Separate findings into secrets and code vulnerabilities
  const secretResults = [];
  const vulnResults = [];

  for (const { file, findings } of results) {
    const secrets = findings.filter(f => f.category !== 'vulnerability');
    const vulns = findings.filter(f => f.category === 'vulnerability');
    if (secrets.length > 0) secretResults.push({ file, findings: secrets });
    if (vulns.length > 0) vulnResults.push({ file, findings: vulns });
  }

  const stats = {
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    secretsTotal: 0,
    vulnsTotal: 0,
    filesScanned
  };

  for (const { findings } of results) {
    for (const f of findings) {
      stats.total++;
      stats[f.severity] = (stats[f.severity] || 0) + 1;
      if (f.category === 'vulnerability') stats.vulnsTotal++;
      else stats.secretsTotal++;
    }
  }

  output.header('Scan Results');

  if (results.length === 0) {
    output.success('No secrets or vulnerabilities detected in your codebase!');
    console.log();
    console.log(chalk.gray('Note: Uses pattern matching + entropy scoring. Test files excluded by default.'));
    console.log(chalk.gray('Tip:  Run with --include-tests to also scan test files.'));
    console.log(chalk.gray('Tip:  Add a .praxisignore file to exclude paths.'));
  } else {
    // ── Secrets section ────────────────────────────────────────────────────
    if (secretResults.length > 0) {
      console.log();
      console.log(chalk.red.bold(`  Secrets (${stats.secretsTotal})`));
      console.log(chalk.red('  ' + '─'.repeat(58)));

      for (const { file, findings } of secretResults) {
        const relPath = displayPath(file, rootPath);
        for (const f of findings) {
          output.finding(relPath, f.line, f.patternName, f.severity, f.matched, f.description, f.confidence);
        }
      }
    }

    // ── Code Vulnerabilities section ───────────────────────────────────────
    if (vulnResults.length > 0) {
      console.log();
      console.log(chalk.yellow.bold(`  Code Vulnerabilities (${stats.vulnsTotal})`));
      console.log(chalk.yellow('  ' + '─'.repeat(58)));

      for (const { file, findings } of vulnResults) {
        const relPath = displayPath(file, rootPath);
        for (const f of findings) {
          output.vulnerabilityFinding(relPath, f.line, f.patternName, f.severity, f.matched, f.description);
        }
      }
    }

    // Remind about suppressions
    console.log();
    console.log(chalk.gray('Suppress a finding: add  # praxis-ignore  as a comment on that line'));
    console.log(chalk.gray('Exclude a path:     add it to .praxisignore'));
    console.log();

    if (secretResults.length > 0) output.recommendations();
    if (vulnResults.length > 0) output.vulnRecommendations();
  }

  output.summary(stats);
}

function outputJSON(results, filesScanned, rootPath) {
  const jsonOutput = {
    success: results.length === 0,
    filesScanned,
    totalFindings: 0,
    findings: []
  };

  for (const { file, findings } of results) {
    for (const f of findings) {
      const rf = redactFinding(f);
      jsonOutput.totalFindings++;
      jsonOutput.findings.push({
        // `results` is keyed by the raw absolute glob path, so this command never
        // passes through the orchestrator's normalisation. Without it the JSON
        // report published the absolute path, username and all — worse than the
        // drive-letter stripping this replaced.
        file: displayPath(file, rootPath),
        line: f.line,
        column: f.column,
        category: f.category || 'secret',
        severity: f.severity,
        confidence: f.confidence,
        type: f.patternName,
        matched: rf.matched,
        description: f.description
      });
    }
  }

  console.log(JSON.stringify(jsonOutput, null, 2));
}

// =============================================================================
// SARIF OUTPUT (GitHub Code Scanning compatible)
// =============================================================================

/**
 * Output findings in SARIF 2.1.0 format.
 * Feed this into GitHub's Security tab:
 *   npx praxis-sec scan . --sarif > results.sarif
 *
 * Then upload via:
 *   github/codeql-action/upload-sarif@v3
 */
/**
 * SARIF output for GitHub Code Scanning.
 *
 * Delegates to the shared serializer in `cli/core/output/sarif.js`; this used
 * to be a private copy. That copy also disagreed with itself — it gave a `low` finding
 * rule-level `note` but result-level `warning` — and hardcoded the SARIF spec version
 * `2.1.0` as the tool driver version.
 *
 * `allResults` arrives as `[{ file, findings }]`, so findings are flattened with their
 * file attached before serializing. `--sarif` writes to stdout; redirect it.
 */
function renderSARIF(allResults, rootPath) {
  return renderFindingsSARIF(allResults, { rootPath });
}
