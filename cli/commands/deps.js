/**
 * Deps Command
 * ============
 *
 * Audit project dependencies for known CVEs using the package manager's
 * built-in audit tool (npm, yarn, pnpm, pip-audit, bundler-audit).
 *
 * USAGE:
 *   npx praxis-sec deps [path]    Audit dependencies in the project
 *   npx praxis-sec deps . --fix   Also run the package manager fix command
 *
 * SUPPORTED PACKAGE MANAGERS:
 *   npm     →  npm audit --json
 *   yarn    →  yarn audit --json (NDJSON format)
 *   pnpm    →  pnpm audit --json
 *   pip     →  pip-audit --format json  (requires: pip install pip-audit)
 *   bundler →  bundle-audit check       (requires: gem install bundler-audit)
 *
 * EXIT CODES:
 *   0 - No vulnerabilities found (or tool not available)
 *   1 - Vulnerabilities found
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSafe } from '../core/safe-exec.js';
import { queryOSV } from './live-advisories.js';
import chalk from 'chalk';
import ora from 'ora';
import * as output from '../utils/output.js';
import { validateDir } from '../core/fs.js';

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function depsCommand(targetPath = '.', options = {}) {
  const jsonMode = Boolean(options.json);
  const absolutePath = validateDir(targetPath, { exitOnMissing: false });
  if (!absolutePath) {
    const resolved = path.resolve(targetPath || '.');
    const errMsg = !fs.existsSync(resolved)
      ? `Path does not exist: ${resolved}`
      : `Target must be a directory: ${resolved}`;
    if (jsonMode) {
      console.log(JSON.stringify({ target: resolved, error: errMsg, vulns: [] }, null, 2));
    } else {
      output.error(errMsg);
    }
    process.exitCode = 1;
    return;
  }

  if (!jsonMode) {
    console.log();
    output.header('Dependency Audit');
    console.log();
  }

  // ── 1. Detect package manager ─────────────────────────────────────────────
  const pm = detectPackageManager(absolutePath);

  if (!pm) {
    if (jsonMode) {
      console.log(JSON.stringify({
        target: absolutePath,
        packageManager: null,
        manifest: null,
        toolMissing: false,
        vulns: [],
      }, null, 2));
    } else {
      console.log(chalk.gray('  No supported package manifest found.'));
      console.log(chalk.gray('  Supported: package.json (npm/yarn/pnpm), requirements.txt (pip), Gemfile (bundler)'));
      console.log();
    }
    return;
  }

  if (!jsonMode) {
    console.log(chalk.gray(`  Package manager: ${chalk.white(pm.name)}   Manifest: ${chalk.white(pm.manifest)}`));
    console.log();
  }

  // ── 2. Run audit ──────────────────────────────────────────────────────────
  const spinner = jsonMode ? null : ora({ text: `Running ${pm.name} audit...`, color: 'cyan' }).start();
  let vulns;

  try {
    vulns = await runAudit(pm, absolutePath);
    if (spinner) spinner.stop();
  } catch (err) {
    if (spinner) spinner.stop();
    if (err.code === 'ENOENT' || /not found|not recognized|command not found/i.test(err.message)) {
      if (jsonMode) {
        console.log(JSON.stringify({
          target: absolutePath,
          packageManager: pm.name,
          manifest: pm.manifest,
          toolMissing: true,
          installHint: pm.installHint || null,
          vulns: [],
        }, null, 2));
      } else {
        output.warning(`${pm.name} is not installed or not in PATH.`);
        if (pm.installHint) {
          console.log(chalk.gray(`  Install it with: `) + chalk.cyan(pm.installHint));
        }
        console.log();
      }
      return;
    }
    if (jsonMode) {
      console.log(JSON.stringify({
        target: absolutePath,
        packageManager: pm.name,
        manifest: pm.manifest,
        toolMissing: false,
        error: err.message,
        vulns: [],
      }, null, 2));
    } else {
      output.error(`Audit failed: ${err.message}`);
      console.log(chalk.gray(`  Try running manually: `) + chalk.cyan(pm.auditCommand));
      console.log();
    }
    process.exitCode = 1;
    return;
  }

  // ── 3. No vulnerabilities ─────────────────────────────────────────────────
  if (vulns.length === 0) {
    if (jsonMode) {
      console.log(JSON.stringify({
        target: absolutePath,
        packageManager: pm.name,
        manifest: pm.manifest,
        toolMissing: false,
        vulns: [],
      }, null, 2));
    } else {
      output.success(`No known vulnerabilities in your ${pm.name} dependencies!`);
      console.log();
    }
    process.exitCode = 0;
    return;
  }

  // ── 4. Enrich with EPSS scores ──────────────────────────────────────────
  const cves = vulns.map(v => v.cve).filter(Boolean);
  if (cves.length > 0) {
    const epssSpinner = jsonMode ? null : ora({ text: 'Fetching EPSS exploit probability scores...', color: 'cyan' }).start();
    try {
      const epssData = await fetchEPSS(cves);
      for (const v of vulns) {
        if (v.cve && epssData[v.cve]) {
          v.epss = epssData[v.cve].epss;
          v.percentile = epssData[v.cve].percentile;
        }
      }
      if (epssSpinner) epssSpinner.succeed(chalk.gray(`EPSS scores fetched for ${Object.keys(epssData).length} CVE(s)`));
    } catch {
      if (epssSpinner) epssSpinner.stop();
      // EPSS is optional — continue without it
    }
  }

  // ── 5. Display findings ───────────────────────────────────────────────────
  if (jsonMode) {
    console.log(JSON.stringify({
      target: absolutePath,
      packageManager: pm.name,
      manifest: pm.manifest,
      toolMissing: false,
      vulns,
    }, null, 2));
  } else {
    printDepFindings(vulns, pm);

    // ── 6. Optionally fix ─────────────────────────────────────────────────────
    if (options.fix) {
      console.log();
      console.log(chalk.cyan(`  Running: ${pm.fixCommand}`));
      try {
        if (pm.name === 'yarn') {
          output.warning('Automatic Yarn fixes are disabled for safety; update dependencies manually.');
        } else {
          const fixArgs = pm.type === 'npm-v2' ? ['audit', 'fix', '--ignore-scripts'] : ['audit', '--fix'];
          execFileSafe(pm.name, fixArgs, {
            cwd: absolutePath,
            stdio: 'inherit',
            env: sanitizedPackageManagerEnv(),
            timeout: 300000,
          });
        }
      } catch {
        output.warning('Fix command exited with errors — some vulnerabilities may require manual updates.');
      }
    }
  }

  process.exitCode = 1;
}

// =============================================================================
// PACKAGE MANAGER DETECTION
// =============================================================================

function detectPackageManager(rootPath) {
  // Node.js — detect specific lock file first for accuracy
  if (fs.existsSync(path.join(rootPath, 'pnpm-lock.yaml'))) {
    return {
      name: 'pnpm',
      manifest: 'package.json',
      auditCommand: 'pnpm audit --json',
      fixCommand: 'pnpm audit --fix',
      type: 'npm-v2'
    };
  }

  if (fs.existsSync(path.join(rootPath, 'yarn.lock'))) {
    return {
      name: 'yarn',
      manifest: 'package.json',
      auditCommand: 'yarn audit --json',
      fixCommand: 'yarn upgrade',
      type: 'yarn'
    };
  }

  if (fs.existsSync(path.join(rootPath, 'package.json'))) {
    return {
      name: 'npm',
      manifest: 'package.json',
      auditCommand: 'npm audit --json',
      fixCommand: 'npm audit fix',
      type: 'npm-v2'
    };
  }

  // Python
  if (fs.existsSync(path.join(rootPath, 'requirements.txt'))) {
    return {
      name: 'pip-audit',
      manifest: 'requirements.txt',
      auditCommand: 'pip-audit --format json -r requirements.txt',
      fixCommand: 'pip-audit --fix -r requirements.txt',
      type: 'pip',
      installHint: 'pip install pip-audit'
    };
  }

  // Ruby
  if (fs.existsSync(path.join(rootPath, 'Gemfile.lock'))) {
    return {
      name: 'bundler-audit',
      manifest: 'Gemfile.lock',
      auditCommand: 'bundle-audit check',
      fixCommand: 'bundle update',
      type: 'bundler',
      installHint: 'gem install bundler-audit'
    };
  }

  return null;
}

// =============================================================================
// RUNNING THE AUDIT
// =============================================================================

/**
 * Run the package manager audit and return normalized vulnerability list.
 * Catches exit code 1 (vulnerabilities found) which is NOT a real error.
 */
const emptyNpmConfigPaths = new Map();
function emptyNpmConfig(slot = 'user') {
  if (!emptyNpmConfigPaths.has(slot)) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-npm-config-'));
    const file = path.join(dir, `.empty-${slot}-npmrc`);
    fs.writeFileSync(file, '');
    emptyNpmConfigPaths.set(slot, file);
  }
  return emptyNpmConfigPaths.get(slot);
}

function sanitizedPackageManagerEnv() {
  return {
    ...process.env,
    NPM_CONFIG_USERCONFIG: emptyNpmConfig('user'),
    NPM_CONFIG_GLOBALCONFIG: emptyNpmConfig('global'),
    npm_config_ignore_scripts: 'true',
    npm_config_script_shell: process.execPath,
  };
}

function createIsolatedAuditDir(rootPath) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-deps-audit-'));
  try { fs.chmodSync(dir, 0o700); } catch { /* best effort */ }
  for (const name of ['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock']) {
    const src = path.join(rootPath, name);
    if (fs.existsSync(src)) fs.copyFileSync(src, path.join(dir, name));
  }
  const emptyUserConfig = path.join(dir, '.empty-user-npmrc');
  const emptyGlobalConfig = path.join(dir, '.empty-global-npmrc');
  fs.writeFileSync(emptyUserConfig, '');
  fs.writeFileSync(emptyGlobalConfig, '');
  return {
    dir,
    env: { ...sanitizedPackageManagerEnv(), NPM_CONFIG_USERCONFIG: emptyUserConfig, NPM_CONFIG_GLOBALCONFIG: emptyGlobalConfig },
    cleanup: () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } },
  };
}

function yarnSelectors(header) {
  const text = header.slice(0, -1).trim();
  const parts = text.match(/"[^"]+"|[^,\s]+/g) || [];
  return parts.map(part => part.replace(/^"|"$/g, '')).filter(Boolean);
}

function packageFromSelector(selector) {
  const at = selector.lastIndexOf('@');
  if (at <= 0) return null;
  const name = selector.slice(0, at);
  if (!name || name === '@') return null;
  return name;
}

function extractYarnDependencies(rootPath) {
  const deps = [];
  const seen = new Set();
  const add = (name, version) => {
    const key = `${name}@${version}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push({ name, version, ecosystem: 'npm', file: path.join(rootPath, 'yarn.lock') });
  };

  const lockPath = path.join(rootPath, 'yarn.lock');
  if (fs.existsSync(lockPath)) {
    const lines = fs.readFileSync(lockPath, 'utf8').split('\n');
    let selectors = [];
    for (const line of lines) {
      if (/^\S/.test(line) && line.trimEnd().endsWith(':')) {
        selectors = yarnSelectors(line);
        continue;
      }
      if (!selectors.length) continue;
      const version = line.match(/^\s+version\s+"?([^"\s]+)"?/) || line.match(/^\s+version:\s*([^\s]+)/);
      if (!version) continue;
      for (const selector of selectors) {
        const name = packageFromSelector(selector);
        if (name) add(name, version[1]);
      }
      selectors = [];
    }
  }

  const pkgPath = path.join(rootPath, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      for (const [name, range] of Object.entries({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) })) {
        const version = String(range).trim();
        if (/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(version)) add(name, version);
      }
    } catch { /* malformed manifest: lockfile results remain usable */ }
  }
  return deps;
}

async function auditYarnViaOsv(rootPath) {
  const deps = extractYarnDependencies(rootPath);
  if (!deps.length) return [];
  const advisories = await queryOSV(deps);
  const seen = new Set();
  const vulns = [];
  for (const adv of advisories) {
    const key = `${adv.package}:${adv.id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    vulns.push({
      name: adv.package,
      range: `==${adv.version}`,
      severity: adv.severity,
      title: adv.summary || adv.id,
      cve: adv.aliases?.find(a => a.startsWith('CVE-')) || (adv.id.startsWith('CVE-') ? adv.id : null),
      url: `https://osv.dev/vulnerability/${adv.id}`,
      fix: null,
      isDirect: false,
    });
  }
  return vulns;
}

async function runAudit(pm, cwd) {
  if (pm.type === 'yarn') return auditYarnViaOsv(cwd);
  if (pm.type === 'pip') {
    const stdout = execFileSafe(pm.name, ['--format', 'json', '-r', 'requirements.txt'], {
      cwd, encoding: 'utf8', timeout: 120000, maxBuffer: 32 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return parsePipAudit(stdout);
  }
  if (pm.type === 'bundler') {
    const stdout = execFileSafe(pm.name, ['check'], {
      cwd, encoding: 'utf8', timeout: 120000, maxBuffer: 32 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return parseBundlerAudit(stdout);
  }
  const isolated = createIsolatedAuditDir(cwd);
  try {
    const args = pm.name === 'npm' ? ['audit', '--json', '--ignore-scripts'] : ['audit', '--json'];
    const stdout = execFileSafe(pm.name, args, {
      cwd: isolated.dir,
      env: isolated.env,
      encoding: 'utf8',
      timeout: 120000,
      maxBuffer: 32 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return parseNpmAudit(stdout);
  } catch (err) {
    if (err.stdout) return parseNpmAudit(err.stdout.toString());
    throw err;
  } finally {
    isolated.cleanup();
  }
}

// =============================================================================
// AUDIT PARSERS
// =============================================================================

/**
 * Parse npm audit v7+ JSON (auditReportVersion: 2).
 * Also works for pnpm which uses the same format.
 */
function parseNpmAudit(jsonStr) {
  let data;
  try {
    data = JSON.parse(jsonStr);
  } catch {
    throw new Error('Dependency audit did not produce valid JSON');
  }
  if (!data || data.error || (!data.vulnerabilities && !data.advisories)) {
    throw new Error('Dependency audit did not produce an audit report');
  }

  const vulns = [];

  if (data.auditReportVersion === 2) {
    // npm v7+ format
    for (const [name, vuln] of Object.entries(data.vulnerabilities || {})) {
      // Find the advisory details (via array may contain objects or strings)
      const advisory = Array.isArray(vuln.via)
        ? vuln.via.find(v => typeof v === 'object')
        : null;

      vulns.push({
        name,
        range: vuln.range || 'unknown',
        severity: vuln.severity || 'unknown',
        title: advisory?.title || name,
        cve: advisory?.cves?.[0] || null,
        url: advisory?.url || null,
        fix: vuln.fixAvailable
          ? (typeof vuln.fixAvailable === 'object'
            ? `npm install ${vuln.fixAvailable.name}@${vuln.fixAvailable.version}`
            : 'npm audit fix')
          : null,
        isDirect: vuln.isDirect ?? false
      });
    }
  } else {
    // npm v6 format (legacy)
    for (const [, adv] of Object.entries(data.advisories || {})) {
      vulns.push({
        name: adv.module_name,
        range: adv.vulnerable_versions,
        severity: adv.severity,
        title: adv.title,
        cve: adv.cves?.[0] || null,
        url: adv.url || null,
        fix: adv.patched_versions !== '<0.0.0'
          ? `npm install ${adv.module_name}@"${adv.patched_versions}"`
          : null,
        isDirect: true
      });
    }
  }

  // Deduplicate by package name (transitive deps appear multiple times)
  const seen = new Set();
  return vulns.filter(v => {
    const key = `${v.name}:${v.severity}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Parse pip-audit JSON output.
 * Format: [{ name, version, vulns: [{ id, fix_versions, description }] }]
 */
function parsePipAudit(jsonStr) {
  let data;
  try {
    data = JSON.parse(jsonStr);
  } catch {
    throw new Error('Dependency audit did not produce valid JSON');
  }

  const dependencies = Array.isArray(data) ? data : data?.dependencies;
  if (!Array.isArray(dependencies)) throw new Error('Dependency audit did not produce an audit report');

  const vulns = [];
  for (const pkg of dependencies) {
    for (const vuln of (pkg.vulns || [])) {
      const fixVersion = vuln.fix_versions?.[0];
      vulns.push({
        name: pkg.name,
        range: `==${pkg.version}`,
        severity: 'high', // pip-audit doesn't reliably report CVSS severity
        title: (vuln.description || vuln.id).slice(0, 100),
        cve: vuln.id.startsWith('CVE-') ? vuln.id : null,
        url: `https://osv.dev/vulnerability/${vuln.id}`,
        fix: fixVersion ? `pip install "${pkg.name}>=${fixVersion}"` : null,
        isDirect: true
      });
    }
  }

  return vulns;
}

/**
 * Parse bundler-audit text output (plain text format).
 */
function parseBundlerAudit(text) {
  const vulns = [];
  const blocks = text.split(/\n(?=Name:)/);

  for (const block of blocks) {
    const name = block.match(/^Name:\s*(.+)/m)?.[1]?.trim();
    const version = block.match(/Version:\s*(.+)/m)?.[1]?.trim();
    const cve = block.match(/CVE:\s*(.+)/m)?.[1]?.trim();
    const title = block.match(/Title:\s*(.+)/m)?.[1]?.trim();
    const solution = block.match(/Solution:\s*(.+)/m)?.[1]?.trim();

    if (name) {
      vulns.push({
        name,
        range: version ? `==${version}` : 'unknown',
        severity: 'high',
        title: title || cve || name,
        cve: cve || null,
        url: cve ? `https://www.cve.org/CVERecord?id=${cve}` : null,
        fix: solution ? `bundle update ${name}` : null,
        isDirect: true
      });
    }
  }

  return vulns;
}

// =============================================================================
// EPSS (Exploit Prediction Scoring System)
// =============================================================================

/**
 * Fetch EPSS scores from FIRST.org API for a list of CVEs.
 * Returns { 'CVE-2023-1234': { epss: 0.942, percentile: 0.99 }, ... }
 * API docs: https://www.first.org/epss/api
 */
async function fetchEPSS(cves) {
  if (cves.length === 0) return {};

  // API accepts up to 100 CVEs per request — batch if needed
  const results = {};
  const batches = [];
  for (let i = 0; i < cves.length; i += 100) {
    batches.push(cves.slice(i, i + 100));
  }

  for (const batch of batches) {
    const url = `https://api.first.org/data/v1/epss?cve=${batch.join(',')}`; // praxis-ignore — hardcoded FIRST.org API endpoint, CVE IDs are from audit results not user input
    const response = await fetch(url, { // praxis-ignore — EPSS API fetch with fixed base URL
      headers: { 'Accept': 'application/json' },
      signal: AbortSignal.timeout(10000),
    });

    if (!response.ok) continue;

    const json = await response.json();
    for (const entry of (json.data || [])) {
      results[entry.cve] = {
        epss: parseFloat(entry.epss),
        percentile: parseFloat(entry.percentile),
      };
    }
  }

  return results;
}

// =============================================================================
// OUTPUT
// =============================================================================

const SEVERITY_ORDER = { critical: 0, high: 1, moderate: 2, medium: 2, low: 3, unknown: 4 };
const SEVERITY_COLOR = {
  critical: chalk.red.bold,
  high: chalk.red,
  moderate: chalk.yellow,
  medium: chalk.yellow,
  low: chalk.gray,
  unknown: chalk.gray
};

function printDepFindings(vulns, pm) {
  // Sort by severity
  const sorted = [...vulns].sort((a, b) =>
    (SEVERITY_ORDER[a.severity] ?? 4) - (SEVERITY_ORDER[b.severity] ?? 4)
  );

  const counts = {};
  for (const v of vulns) {
    counts[v.severity] = (counts[v.severity] || 0) + 1;
  }

  console.log(chalk.red.bold(`  Dependency Vulnerabilities (${vulns.length})`));
  console.log(chalk.red('  ' + '─'.repeat(58)));
  console.log();

  for (const v of sorted) {
    const sevColor = SEVERITY_COLOR[v.severity] || chalk.gray;
    const sevLabel = `[${v.severity.toUpperCase()}]`;

    console.log(
      `  ${sevColor(sevLabel.padEnd(12))}` +
      chalk.white(`${v.name}`) +
      chalk.gray(`@${v.range}`)
    );
    console.log(chalk.gray(`              ${v.title}`));
    if (v.cve) {
      console.log(chalk.gray(`              ${v.cve}`) + (v.url ? chalk.gray(`  ${v.url}`) : ''));
    }
    if (v.epss != null) {
      const pct = (v.epss * 100).toFixed(1);
      const epssColor = v.epss >= 0.5 ? chalk.red.bold
        : v.epss >= 0.1 ? chalk.yellow
        : chalk.gray;
      const label = v.epss >= 0.5 ? ' — actively exploited in the wild'
        : v.epss >= 0.1 ? ' — elevated exploit activity'
        : '';
      console.log(epssColor(`              EPSS: ${pct}% exploit probability`) + chalk.gray(label));
    }
    if (v.fix) {
      console.log(chalk.gray('              Fix: ') + chalk.cyan(v.fix));
    }
    console.log();
  }

  console.log(chalk.cyan('='.repeat(60)));
  console.log(chalk.red.bold(`  ⚠ Found ${vulns.length} vulnerable package(s)`));
  for (const [sev, count] of Object.entries(counts).sort(([a], [b]) => (SEVERITY_ORDER[a] ?? 4) - (SEVERITY_ORDER[b] ?? 4))) {
    const color = SEVERITY_COLOR[sev] || chalk.gray;
    console.log(color(`    • ${sev}: ${count}`));
  }
  console.log(chalk.gray(`  Run: `) + chalk.cyan(pm.fixCommand) + chalk.gray('   to apply automatic fixes'));
  console.log(chalk.cyan('='.repeat(60)));
  console.log();
}

// =============================================================================
// INTERNAL: run audit and return normalized vulns (used by score command)
// =============================================================================

/**
 * Run the dependency audit for a given path and return normalized vulnerabilities.
 * Returns { pm, vulns, error? }. An unavailable audit is never a clean audit.
 * Does not print anything — used programmatically by other commands.
 */
export async function runDepsAudit(rootPath) {
  const pm = detectPackageManager(rootPath);
  if (!pm) return { pm: null, vulns: [] };

  try {
    const vulns = await runAudit(pm, rootPath);
    return { pm, vulns };
  } catch {
    return { pm, vulns: [], error: `${pm.name} dependency audit could not be completed` };
  }
}
