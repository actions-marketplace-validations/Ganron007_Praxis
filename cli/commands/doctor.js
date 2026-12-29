/**
 * Doctor Command — Environment Diagnostics
 * ==========================================
 *
 * Checks Node.js version, git, npm, API keys, ignore files,
 * cache directory, and package version.
 *
 * USAGE:
 *   npx praxis-sec doctor
 */

import { execFileSafe } from '../core/safe-exec.js';
import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import { buildOrchestratorAsync } from '../agents/index.js';
import { autoDetectProvider, describeLlmConfig } from '../providers/llm-provider.js';
import { toolVersion, isNewerVersion } from '../core/version.js';

const PACKAGE_VERSION = toolVersion();

export async function doctorCommand() {
  console.log();
  console.log(chalk.cyan.bold('  Praxis Doctor'));
  console.log(chalk.gray('  ' + '─'.repeat(50)));
  console.log();

  let allGood = true;

  // 1. Node.js version
  const nodeVersion = process.version;
  const nodeMajor = parseInt(nodeVersion.slice(1), 10);
  const nodeMinor = parseInt(nodeVersion.slice(1).split('.')[1], 10);
  if (nodeMajor > 24 || (nodeMajor === 24 && nodeMinor >= 15)) {
    pass(`Node.js ${nodeVersion} (requires ≥24.15)`);
  } else {
    fail(`Node.js ${nodeVersion} — requires ≥24.15`);
    allGood = false;
  }

  // 2. Git
  try {
    const gitVersion = execFileSafe('git', ['--version'], { encoding: 'utf-8' }).trim();
    pass(gitVersion.replace('git version ', 'git v'));
  } catch {
    fail('git not found (needed for guard, git-history-scanner)');
    allGood = false;
  }

  // 3. Package manager
  const managers = ['npm', 'yarn', 'pnpm'];
  let foundPm = false;
  for (const pm of managers) {
    try {
      // Fixed package-manager names only; safe-exec resolves the trusted
      // executable and npm runs through node + npm-cli.js (no shell shim).
      const ver = execFileSafe(pm, ['--version'], { encoding: 'utf-8' }).trim();
      pass(`${pm} v${ver}`);
      foundPm = true;
      break;
    } catch { /* try next */ }
  }
  if (!foundPm) {
    fail('No package manager found (npm/yarn/pnpm)');
    allGood = false;
  }

  // 4. LLM configuration (CFG-01: transparent, non-secret)
  const llmConfig = describeLlmConfig(process.cwd());
  if (llmConfig.configured) {
    pass(`LLM provider: ${llmConfig.provider}${llmConfig.model ? ` (${llmConfig.model})` : ''}`);
    info(`LLM endpoint: ${llmConfig.endpointHost || 'default'}`);
    info(`LLM config source: ${llmConfig.source}`);
  } else {
    info('No LLM provider configured — Set OPENAI_API_KEY in your shell or ~/.praxis/.env — never commit keys');
  }

  // 5. .praxisignore
  const cwd = process.cwd();
  const ignorePath = path.join(cwd, '.praxisignore');
  if (fs.existsSync(ignorePath)) {
    try {
      const patterns = fs.readFileSync(ignorePath, 'utf-8')
        .split('\n').filter(l => l.trim() && !l.startsWith('#')).length;
      pass(`.praxisignore found (${patterns} patterns)`);
    } catch {
      pass('.praxisignore found');
    }
  } else {
    info('.praxisignore not found (run: praxis project init)');
  }

  // 6. Cache directory
  const cacheDir = path.join(cwd, '.praxis');
  if (fs.existsSync(cacheDir)) {
    try {
      const testFile = path.join(cacheDir, '.doctor-test');
      fs.writeFileSync(testFile, 'test');
      fs.unlinkSync(testFile);
      pass('Cache directory writable');
    } catch {
      fail('Cache directory not writable');
      allGood = false;
    }
  } else {
    info('Cache directory does not exist yet (created on first scan)');
  }

  // 7. Built-in agents & custom plugins
  try {
    const orchestrator = await buildOrchestratorAsync(cwd, { quiet: true });
    const count = orchestrator.agents?.length ?? 0;
    pass(`All ${count} built-in and plugin agents loaded successfully`);
  } catch (err) {
    fail(`Failed to load agents or plugins: ${err.message}`);
    allGood = false;
  }

  // 8. Intel sources connectivity
  try {
    const res = await fetch('https://api.osv.dev/v1/vulns/test', {
      signal: AbortSignal.timeout(3000)
    });
    if (res.status === 200 || res.status === 404) {
      pass('Intel source (OSV) is reachable');
    } else {
      fail(`Intel source (OSV) returned HTTP ${res.status}`);
      allGood = false;
    }
  } catch (err) {
    fail(`Intel source (OSV) is unreachable: ${err.message}`);
    allGood = false;
  }

  // 9. LLM connection test (if configured)
  const provider = autoDetectProvider(cwd);
  if (provider) {
    try {
      const response = await provider.complete(
        "Connection check",
        "Say: connection ok"
      );
      if (response && response.toLowerCase().includes("ok")) {
        pass(`${provider.name} LLM responding successfully`);
      } else {
        fail(`${provider.name} LLM returned unexpected response: ${response}`);
        allGood = false;
      }
    } catch (err) {
      fail(`${provider.name} LLM connection check failed: ${err.message}`);
      allGood = false;
    }
  } else {
    info('No LLM provider configured. Skipping LLM connectivity test.');
  }

  // 10. Version check
  pass(`praxis v${PACKAGE_VERSION}`);
  try {
    const latest = execFileSafe('npm', ['view', 'praxis-sec', 'version'], {
      encoding: 'utf-8', timeout: 5000,
    }).trim();
    if (latest && latest !== PACKAGE_VERSION && isNewerVersion(latest, PACKAGE_VERSION)) {
      const msg = ['v', latest, ' available (current: v', PACKAGE_VERSION, ')'].join('');
      info(msg);
    } else if (latest) {
      pass('Up to date');
    }
  } catch {
    // Skip version check if npm view fails
  }

  console.log();
  if (allGood) {
    console.log(chalk.green.bold('  All checks passed!'));
  } else {
    console.log(chalk.yellow.bold('  Some checks failed. See above for details.'));
  }
  console.log();
}

function pass(msg) {
  console.log(chalk.green('  ✔ ') + chalk.white(msg));
}

function fail(msg) {
  console.log(chalk.red('  ✗ ') + chalk.red(msg));
}

function info(msg) {
  console.log(chalk.gray('  ○ ') + chalk.gray(msg));
}

export default doctorCommand;
