/**
 * Score Command
 * =============
 *
 * Compute a 0-100 security health score for your project.
 * Combines secret detection, code vulnerability detection, and dependency auditing.
 *
 * USAGE:
 *   npx praxis-sec score [path]          Score the project in the current directory
 *   npx praxis-sec score . --no-deps     Skip dependency audit (faster)
 *
 * SCORING ALGORITHM (starts at 100):
 *   Secrets:       critical −25, high −15, medium −5   (capped at −40)
 *   Code Vulns:    critical −20, high −10, medium −3   (capped at −30)
 *   Dependencies:  critical −20, high −10, moderate −5 (capped at −30)
 *
 * GRADES:
 *   A  90–100  Ship it!
 *   B  75–89   Minor issues to review
 *   C  60–74   Fix before shipping
 *   D  40–59   Significant security risks
 *   F  0–39    Not safe to ship
 *
 * EXIT CODES:
 *   0 - Score is A or B (90+/75+)
 *   1 - Score is C or below (< 75)
 */

import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import ora from 'ora';
import {
  SECRET_PATTERNS,
} from '../utils/patterns.js';
import { getLightweightCodePatterns } from '../utils/lightweight-patterns.js';
import { discoverProjectFiles, scanFileSecrets } from '../core/scanner.js';
import { redactFinding } from '../core/output/redact.js';
import { validateDir } from '../core/fs.js';
import { runDepsAudit } from './deps.js';
import * as output from '../utils/output.js';

// =============================================================================
// SCORING CONSTANTS
// =============================================================================

const SECRET_DEDUCTIONS = { critical: 25, high: 15, medium: 5 };
const SECRET_CAP = 40;

const VULN_DEDUCTIONS = { critical: 20, high: 10, medium: 3 };
const VULN_CAP = 30;

const DEP_DEDUCTIONS = { critical: 20, high: 10, moderate: 5, medium: 5 };
const DEP_CAP = 30;

const GRADES = [
  { min: 90, letter: 'A', label: 'Ship it!' },
  { min: 75, letter: 'B', label: 'Minor issues to review' },
  { min: 60, letter: 'C', label: 'Fix before shipping' },
  { min: 40, letter: 'D', label: 'Significant security risks' },
  { min: 0,  letter: 'F', label: 'Not safe to ship' },
];

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function scoreCommand(targetPath = '.', options = {}) {
  const jsonMode = Boolean(options.json);
  const absolutePath = validateDir(targetPath, { exitOnMissing: false });
  if (!absolutePath) {
    const resolved = path.resolve(targetPath || '.');
    const errMsg = !fs.existsSync(resolved)
      ? `Path does not exist: ${resolved}`
      : `Target must be a directory: ${resolved}`;
    if (jsonMode) {
      console.log(JSON.stringify({ target: resolved, error: errMsg }, null, 2));
    } else {
      output.error(errMsg);
    }
    process.exitCode = 1;
    return;
  }

  if (!jsonMode) {
    console.log();
    output.header('Security Health Score');
    console.log();
  }

  const runDeps = options.deps !== false; // --no-deps sets options.deps = false

  // ── 1. Scan for secrets and code vulns ──────────────────────────────────────
  const spinner = jsonMode ? null : ora({ text: 'Scanning for secrets and vulnerabilities...', color: 'cyan' }).start();

  let findings = [];
  let filesScanned;

  try {
    const files = await discoverProjectFiles(absolutePath, {
      includeTests: true,
      respectGitignore: true,
      respectPraxisignore: true,
    });
    filesScanned = files.length;
    if (spinner) spinner.text = `Scanning ${files.length} files...`;

    for (const file of files) {
      const fileFindings = scanFileSecrets(file, {
        patterns: ALL_PATTERNS,
        dedupBy: 'location',
        file: path.relative(absolutePath, file) || path.basename(file),
      });
      findings = findings.concat(fileFindings);
    }
    if (spinner) spinner.stop();
  } catch (err) {
    if (jsonMode) {
      console.log(JSON.stringify({ target: absolutePath, error: err.message }, null, 2));
    } else {
      spinner.fail('Scan failed');
      output.error(err.message);
    }
    process.exitCode = 1;
    return;
  }

  const secretFindings = findings.filter(f => f.category !== 'vulnerability');
  const vulnFindings   = findings.filter(f => f.category === 'vulnerability');

  // ── 2. Dependency audit ──────────────────────────────────────────────────────
  let depVulns = [];
  let pm = null;
  let depsError = null;

  if (runDeps) {
    const depSpinner = jsonMode ? null : ora({ text: 'Auditing dependencies...', color: 'cyan' }).start();
    try {
      const result = await runDepsAudit(absolutePath);
      pm = result.pm;
      depVulns = result.vulns || [];
      depsError = result.error || null;
      if (depSpinner) depSpinner.stop();
    } catch (err) {
      depsError = err.message || 'Dependency audit failed';
      if (depSpinner) depSpinner.stop();
    }
  }

  // ── 3. Compute score ─────────────────────────────────────────────────────────
  const { score, secretDeduction, vulnDeduction, depDeduction, secretCounts, vulnCounts, depCounts } =
    computeScore(secretFindings, vulnFindings, depVulns);

  const grade = GRADES.find(g => score >= g.min);

  // ── 4. Print results ─────────────────────────────────────────────────────────
  if (jsonMode) {
    const redactedFindings = findings.map(f => redactFinding(
      f.category === 'vulnerability' ? f : { ...f, category: f.category || 'secrets' }
    ));
    console.log(JSON.stringify({
      target: absolutePath,
      mode: 'quick',
      score,
      grade: grade.letter,
      gradeLabel: grade.label,
      filesScanned,
      packageManager: pm?.name || null,
      depsChecked: runDeps && !depsError,
      ...(depsError ? { depsError } : {}),
      deductions: {
        secrets: secretDeduction,
        vulnerabilities: vulnDeduction,
        dependencies: depDeduction,
      },
      counts: {
        secrets: secretFindings.length,
        vulnerabilities: vulnFindings.length,
        dependencies: depVulns.length,
        bySeverity: {
          secrets: secretCounts,
          vulnerabilities: vulnCounts,
          dependencies: depCounts,
        },
      },
      findings: redactedFindings,
      depVulns,
    }, null, 2));
  } else {
    printScore(score, grade, {
      secretDeduction, vulnDeduction, depDeduction,
      secretCounts, vulnCounts, depCounts,
      filesScanned, pm, runDeps, depsError
    });
  }

  // Exit 0 for A/B, exit 1 for C/D/F
  process.exitCode = score >= 75 ? 0 : 1;
  return;
}

// =============================================================================
// SCORE COMPUTATION
// =============================================================================

function computeScore(secretFindings, vulnFindings, depVulns) {
  // ── Count by severity ────────────────────────────────────────────────────────
  const secretCounts = countBySeverity(secretFindings);
  const vulnCounts   = countBySeverity(vulnFindings);
  const depCounts    = countBySeverity(depVulns);

  // ── Compute deductions ───────────────────────────────────────────────────────
  let secretDeduction = 0;
  for (const [sev, pts] of Object.entries(SECRET_DEDUCTIONS)) {
    secretDeduction += (secretCounts[sev] || 0) * pts;
  }
  secretDeduction = Math.min(secretDeduction, SECRET_CAP);

  let vulnDeduction = 0;
  for (const [sev, pts] of Object.entries(VULN_DEDUCTIONS)) {
    vulnDeduction += (vulnCounts[sev] || 0) * pts;
  }
  vulnDeduction = Math.min(vulnDeduction, VULN_CAP);

  let depDeduction = 0;
  for (const [sev, pts] of Object.entries(DEP_DEDUCTIONS)) {
    depDeduction += (depCounts[sev] || 0) * pts;
  }
  depDeduction = Math.min(depDeduction, DEP_CAP);

  const score = Math.max(0, 100 - secretDeduction - vulnDeduction - depDeduction);

  return { score, secretDeduction, vulnDeduction, depDeduction, secretCounts, vulnCounts, depCounts };
}

function countBySeverity(findings) {
  const counts = {};
  for (const f of findings) {
    const sev = f.severity || 'unknown';
    counts[sev] = (counts[sev] || 0) + 1;
  }
  return counts;
}

// =============================================================================
// OUTPUT
// =============================================================================

const GRADE_COLOR = {
  A: chalk.green.bold,
  B: chalk.cyan.bold,
  C: chalk.yellow.bold,
  D: chalk.red,
  F: chalk.red.bold,
};

function printScore(score, grade, ctx) {
  const gradeColor = GRADE_COLOR[grade.letter] || chalk.white;
  const scoreColor = score >= 75 ? chalk.green.bold : score >= 60 ? chalk.yellow.bold : chalk.red.bold;

  // ── Score headline ───────────────────────────────────────────────────────────
  console.log(
    chalk.white.bold('  Praxis Score: ') +
    scoreColor(`${score}/100`) +
    chalk.gray('  ') +
    gradeColor(`${grade.letter}`) +
    chalk.gray(` — ${grade.label}`)
  );
  console.log(chalk.cyan('  ' + '─'.repeat(58)));
  console.log();

  // ── Row: Secrets ─────────────────────────────────────────────────────────────
  const secretCount = Object.values(ctx.secretCounts).reduce((a, b) => a + b, 0);
  const secretIcon = secretCount === 0 ? chalk.green('✔') : chalk.red('✘');
  const secretStatus = secretCount === 0
    ? chalk.green('0 found')
    : chalk.red(`${secretCount} found`);
  const secretDeductStr = ctx.secretDeduction === 0
    ? chalk.gray('+0 deductions')
    : chalk.red(`−${ctx.secretDeduction} points`) + chalk.gray(` (${formatCounts(ctx.secretCounts)})`);

  console.log(
    `  ${secretIcon}  ${chalk.white.bold('Secrets       ')}  ${secretStatus.padEnd(18)}  ${secretDeductStr}`
  );

  // ── Row: Code Vulns ───────────────────────────────────────────────────────────
  const vulnCount = Object.values(ctx.vulnCounts).reduce((a, b) => a + b, 0);
  const vulnIcon = vulnCount === 0 ? chalk.green('✔') : chalk.yellow('✘');
  const vulnStatus = vulnCount === 0
    ? chalk.green('0 found')
    : chalk.yellow(`${vulnCount} found`);
  const vulnDeductStr = ctx.vulnDeduction === 0
    ? chalk.gray('+0 deductions')
    : chalk.yellow(`−${ctx.vulnDeduction} points`) + chalk.gray(` (${formatCounts(ctx.vulnCounts)})`);

  console.log(
    `  ${vulnIcon}  ${chalk.white.bold('Code Vulns    ')}  ${vulnStatus.padEnd(18)}  ${vulnDeductStr}`
  );

  // ── Row: Dependencies ─────────────────────────────────────────────────────────
  if (ctx.runDeps) {
    const depCount = Object.values(ctx.depCounts).reduce((a, b) => a + b, 0);
    const depIcon = ctx.depsError ? chalk.yellow('⚠') : depCount === 0 ? chalk.green('✔') : chalk.red('✘');
    const depLabel = 'Dependencies  ';

    let depStatus, depDeductStr;

    if (ctx.depsError) {
      depStatus  = chalk.yellow('audit failed');
      depDeductStr = chalk.gray(`(${ctx.depsError})`);
    } else if (!ctx.pm) {
      depStatus  = chalk.gray('no manifest');
      depDeductStr = chalk.gray('+0 deductions');
    } else if (depCount === 0) {
      depStatus  = chalk.green('0 CVEs');
      depDeductStr = chalk.gray('+0 deductions');
    } else {
      depStatus  = chalk.red(`${depCount} CVEs`);
      depDeductStr = chalk.red(`−${ctx.depDeduction} points`) + chalk.gray(` (${formatCounts(ctx.depCounts)})`);
    }

    console.log(
      `  ${depIcon}  ${chalk.white.bold(depLabel)}  ${depStatus.padEnd(18)}  ${depDeductStr}`
    );
  } else {
    console.log(
      `  ${chalk.gray('–')}  ${chalk.gray('Dependencies    skipped (--no-deps)')}`
    );
  }

  console.log();
  console.log(chalk.cyan('  ' + '─'.repeat(58)));
  console.log(chalk.gray(`  Files scanned: ${ctx.filesScanned}`));

  // ── Next steps ────────────────────────────────────────────────────────────────
  if (score < 100) {
    console.log();
    const actions = [];
    if (Object.values(ctx.secretCounts).some(n => n > 0)) {
      actions.push(chalk.white('  npx praxis-sec fix quick .') + chalk.gray(' # Auto-fix exposed secrets (rewrites source + writes .env)'));
    }
    if (Object.values(ctx.vulnCounts).some(n => n > 0)) {
      actions.push(chalk.white('  npx praxis-sec fix .') + chalk.gray('      # LLM-guided fixes: scan → plan → diff → verify'));
    }
    if (ctx.runDeps && Object.values(ctx.depCounts).some(n => n > 0) && ctx.pm) {
      actions.push(chalk.white(`  npx praxis-sec intel deps .`) + chalk.gray(' # See full dependency CVE details'));
    }
    if (actions.length > 0) {
      console.log(chalk.gray('  Fix issues:'));
      // Deduplicate (agent appears for both secrets and vulns)
      const seen = new Set();
      for (const a of actions) {
        if (!seen.has(a)) { console.log(a); seen.add(a); }
      }
    }
  } else {
    console.log();
    console.log(chalk.green('  All clear — safe to ship!'));
  }

  console.log(chalk.cyan('='.repeat(60)));
  console.log();
}

function formatCounts(counts) {
  const SEV_ORDER = ['critical', 'high', 'moderate', 'medium', 'low'];
  return SEV_ORDER
    .filter(s => counts[s] > 0)
    .map(s => `${counts[s]} ${s}`)
    .join(', ');
}

// =============================================================================
// INTERNAL SCAN (no subprocess — import patterns directly)
// =============================================================================

const ALL_PATTERNS = [...SECRET_PATTERNS, ...getLightweightCodePatterns()];
