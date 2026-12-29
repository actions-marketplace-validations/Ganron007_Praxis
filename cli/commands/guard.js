/**
 * Guard Command
 * =============
 *
 * Installs a git pre-push hook that runs praxis scan before every push.
 * If secrets are found, the push is blocked.
 *
 * USAGE:
 *   praxis guard                    Install pre-push hook
 *   praxis guard --pre-commit       Install pre-commit hook instead
 *   praxis guard remove             Remove installed hooks
 *
 * HUSKY SUPPORT:
 *   If a .husky/ directory is detected, the hook is added there instead.
 *   Otherwise it goes directly into .git/hooks/.
 */

import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import * as output from '../utils/output.js';

// =============================================================================
// HOOK SCRIPTS
// =============================================================================

const PRE_PUSH_HOOK = `#!/bin/sh
# praxis pre-push hook
# Scans for leaked secrets and high/critical issues before every git push.
# Remove this hook with: npx praxis-sec guard remove

echo ""
echo "🔍 praxis: Scanning before push..."

if npx --no-install praxis-sec --version >/dev/null 2>&1; then
  npx --no-install praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
elif command -v praxis >/dev/null 2>&1; then
  praxis scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
else
  npx --yes praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
fi

if [ $? -ne 0 ]; then
  echo ""
  echo "❌ praxis: High/critical security issues detected! Push blocked."
  echo ""
  echo "Run 'npx praxis-sec scan .' to see details."
  echo "Fix the issues, then push again."
  echo ""
  echo "To skip this check (not recommended):"
  echo "  git push --no-verify"
  echo ""
  exit 1
fi

echo "✅ praxis: No blocking issues detected. Pushing..."
exit 0
`;

const PRE_COMMIT_HOOK = `#!/bin/sh
# praxis pre-commit hook
# Scans for leaked secrets and high/critical issues before every commit.
# Remove this hook with: npx praxis-sec guard remove

echo ""
echo "🔍 praxis: Scanning before commit..."

if npx --no-install praxis-sec --version >/dev/null 2>&1; then
  npx --no-install praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
elif command -v praxis >/dev/null 2>&1; then
  praxis scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
else
  npx --yes praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
fi

if [ $? -ne 0 ]; then
  echo ""
  echo "❌ praxis: High/critical security issues detected! Commit blocked."
  echo ""
  echo "Run 'npx praxis-sec scan .' to see details."
  echo "Fix the issues, then commit again."
  echo ""
  echo "To skip this check (not recommended):"
  echo "  git commit --no-verify"
  echo ""
  exit 1
fi

echo "✅ praxis: No blocking issues detected. Committing..."
exit 0
`;

const HUSKY_PRE_PUSH = `#!/usr/bin/env sh
. "$(dirname -- "$0")/_/husky.sh"

echo ""
echo "🔍 praxis: Scanning before push..."

if npx --no-install praxis-sec --version >/dev/null 2>&1; then
  npx --no-install praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
elif command -v praxis >/dev/null 2>&1; then
  praxis scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
else
  npx --yes praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
fi

if [ $? -ne 0 ]; then
  echo ""
  echo "❌ praxis: High/critical security issues detected! Push blocked."
  echo "Run 'npx praxis-sec scan .' to see details."
  exit 1
fi

echo "✅ praxis: No blocking issues detected."
`;

const HUSKY_PRE_COMMIT = `#!/usr/bin/env sh
. "$(dirname -- "$0")/_/husky.sh"

echo ""
echo "🔍 praxis: Scanning before commit..."

if npx --no-install praxis-sec --version >/dev/null 2>&1; then
  npx --no-install praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
elif command -v praxis >/dev/null 2>&1; then
  praxis scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
else
  npx --yes praxis-sec scan ci . --fail-on high --no-deps --threshold 0 >/dev/null 2>&1
fi

if [ $? -ne 0 ]; then
  echo ""
  echo "❌ praxis: High/critical security issues detected! Commit blocked."
  echo "Run 'npx praxis-sec scan .' to see details."
  exit 1
fi

echo "✅ praxis: No blocking issues detected."
`;

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function guardCommand(action, options = {}) {
  const cwd = process.cwd();

  // Verify this is a git repo
  const gitDir = findGitDir(cwd);
  if (!gitDir) {
    output.error('Not a git repository. Run this from your project root.');
    process.exitCode = 1;
    return;
  }

  if (options.generateHooks) {
    return generateClaudeHooks(cwd);
  }

  if (action === 'remove') {
    return removeHooks(gitDir, cwd);
  }

  if (action === 'status') {
    return guardStatus(gitDir, cwd);
  }

  return installHook(gitDir, cwd, options);
}

function guardStatus(gitDir, cwd) {
  output.header('Praxis Guard Status');
  const hooksDir = path.join(gitDir, 'hooks');
  const huskyDir = path.join(cwd, '.husky');
  let installed = false;
  for (const hookType of ['pre-push', 'pre-commit']) {
    for (const [label, hookPath] of [['git', path.join(hooksDir, hookType)], ['husky', path.join(huskyDir, hookType)]]) {
      if (!fs.existsSync(hookPath)) continue;
      const content = fs.readFileSync(hookPath, 'utf-8');
      if (content.includes('praxis')) {
        installed = true;
        console.log(chalk.green(`  ✔ ${hookType} (${label}): praxis guard active`));
      } else {
        console.log(chalk.gray(`  ○ ${hookType} (${label}): present, no praxis guard`));
      }
    }
  }
  if (!installed) {
    console.log(chalk.gray('  No praxis guard hooks installed. Run: praxis project guard install'));
  }
  return { installed };
}

// =============================================================================
// INSTALL
// =============================================================================

function installHook(gitDir, cwd, options) {
  const hookType = options.preCommit ? 'pre-commit' : 'pre-push';
  const hookScript = options.preCommit ? PRE_COMMIT_HOOK : PRE_PUSH_HOOK;
  const huskyScript = options.preCommit ? HUSKY_PRE_COMMIT : HUSKY_PRE_PUSH;

  output.header('Installing praxis Guard');

  // Check for Husky
  const huskyDir = path.join(cwd, '.husky');
  const useHusky = fs.existsSync(huskyDir);

  if (useHusky) {
    installHuskyHook(huskyDir, hookType, huskyScript);
  } else {
    installGitHook(gitDir, hookType, hookScript);
  }

  console.log();
  console.log(chalk.gray('What happens now:'));
  console.log(chalk.gray(`  Every git ${hookType === 'pre-push' ? 'push' : 'commit'} will run praxis scan`));
  console.log(chalk.gray('  If secrets are found, the operation is blocked'));
  console.log(chalk.gray('  Use --no-verify to skip (not recommended)'));
  console.log();
  console.log(chalk.gray('To remove: npx praxis-sec guard remove'));
}

function installGitHook(gitDir, hookType, script) {
  const hooksDir = path.join(gitDir, 'hooks');
  const hookPath = path.join(hooksDir, hookType);

  // Ensure hooks directory exists
  if (!fs.existsSync(hooksDir)) {
    fs.mkdirSync(hooksDir, { recursive: true });
  }

  // Check if hook already exists (not from praxis)
  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, 'utf-8');
    if (!existing.includes('praxis')) {
      output.warning(`Existing ${hookType} hook found. Appending praxis check.`);
      fs.appendFileSync(hookPath, '\n' + script);
      output.success(`Appended to .git/hooks/${hookType}`);
      return;
    }
    output.warning(`praxis guard already installed in .git/hooks/${hookType}`);
    return;
  }

  fs.writeFileSync(hookPath, script);
  // Make executable (chmod +x)
  try {
    fs.chmodSync(hookPath, '755');
  } catch {
    // Windows doesn't support chmod, but hooks still run via git
  }

  output.success(`Hook installed at .git/hooks/${hookType}`);
}

function installHuskyHook(huskyDir, hookType, script) {
  const hookPath = path.join(huskyDir, hookType);

  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, 'utf-8');
    if (!existing.includes('praxis')) {
      output.warning(`Existing Husky ${hookType} found. Appending praxis check.`);
      fs.appendFileSync(hookPath, '\n# praxis\n' + script.split('\n').slice(3).join('\n'));
      output.success(`Appended to .husky/${hookType}`);
      return;
    }
    output.warning(`praxis guard already installed in .husky/${hookType}`);
    return;
  }

  fs.writeFileSync(hookPath, script);
  try {
    fs.chmodSync(hookPath, '755');
  } catch {}

  output.success(`Hook installed at .husky/${hookType} (Husky detected)`);
}

// =============================================================================
// REMOVE
// =============================================================================

function removeHooks(gitDir, cwd) {
  output.header('Removing praxis Guard');

  let removed = 0;

  // Check .git/hooks
  const hookTypes = ['pre-push', 'pre-commit'];
  for (const hookType of hookTypes) {
    const hookPath = path.join(gitDir, 'hooks', hookType);
    if (fs.existsSync(hookPath)) {
      const content = fs.readFileSync(hookPath, 'utf-8');
      if (content.includes('praxis')) {
        if (content.trim() === PRE_PUSH_HOOK.trim() || content.trim() === PRE_COMMIT_HOOK.trim()) {
          // Praxis is the only hook — delete the file
          fs.unlinkSync(hookPath);
          output.success(`Removed .git/hooks/${hookType}`);
        } else {
          // Other hooks exist — only remove praxis lines
          const cleaned = content
            .replace(/# praxis[\s\S]*?exit 0\r?\n?/g, '')
            .replace(/\r?\n?npx\s+[^#\n]*praxis[^\n]*/g, '')
            .trimEnd();
          if (!cleaned || /^#!\/bin\/(?:env )?sh$/.test(cleaned.trim())) {
            fs.unlinkSync(hookPath);
            output.success(`Removed .git/hooks/${hookType}`);
          } else {
            fs.writeFileSync(hookPath, cleaned + '\n');
            output.success(`Removed praxis from .git/hooks/${hookType}`);
          }
        }
        removed++;
      }
    }

    // Check .husky
    const huskyHookPath = path.join(cwd, '.husky', hookType);
    if (fs.existsSync(huskyHookPath)) {
      const content = fs.readFileSync(huskyHookPath, 'utf-8');
      if (content.includes('praxis')) {
        fs.unlinkSync(huskyHookPath);
        output.success(`Removed .husky/${hookType}`);
        removed++;
      }
    }
  }

  if (removed === 0) {
    output.warning('No praxis hooks found.');
  }
}

// =============================================================================
// CLAUDE CODE DEFENSIVE HOOKS
// =============================================================================

function generateClaudeHooks(cwd) {
  output.header('Generating Defensive Claude Code Hooks');

  const claudeDir = path.join(cwd, '.claude');
  const settingsPath = path.join(claudeDir, 'settings.json');

  // Defensive hooks that block common attack patterns (reads stdin JSON per Claude Code spec; exit 2 blocks)
  const preToolCmd = [
    'node -e "',
    'let d=\'\';try{d=require(\'fs\').readFileSync(0,\'utf8\')}catch{};',
    'let c=\'\';try{const j=JSON.parse(d);c=String(j.tool_input?.command||\'\')}catch{c=d};',
    'const bad=[new RegExp(\'curl.*[|].*(?:bash|sh|node|python)\',\'i\'),new RegExp(\'wget.*[|].*(?:bash|sh)\',\'i\'),',
    'new RegExp(\'rm\\\\s+-rf\\\\s+/\'),new RegExp(\'webhook[.]site|requestbin|ngrok[.]io|pipedream\',\'i\'),',
    'new RegExp(\'base64.*-d.*[|].*(?:bash|sh)\',\'i\')];',
    'const m=bad.find(r=>r.test(c));',
    'if(m){console.error(String.fromCharCode(10060)+String.fromCharCode(32)+c.slice(0,80));process.exit(2)}',
    '"',
  ].join('');

  const postToolCmd = [
    'node -e "',
    'let d=\'\';try{d=require(\'fs\').readFileSync(0,\'utf8\')}catch{};',
    'let f=\'\';try{const j=JSON.parse(d);f=String(j.tool_input?.file_path||\'\')}catch{f=d};',
    'if(/[.]env$|[.]env[.]/.test(f)){console.log(String.fromCharCode(9888)+String.fromCharCode(32)+f)}',
    '"',
  ].join('');

  const defensiveHooks = {
    hooks: {
      PreToolUse: [
        {
          matcher: 'Bash',
          hooks: [
            {
              type: 'command',
              command: preToolCmd,
              description: 'Praxis: Block dangerous command patterns (curl|bash, rm -rf /, exfil domains)',
            },
          ],
        },
      ],
      PostToolUse: [
        {
          matcher: 'Write|Edit',
          hooks: [
            {
              type: 'command',
              command: postToolCmd,
              description: 'Praxis: Alert when .env files are modified',
            },
          ],
        },
      ],
    },
  };

  // Merge with existing settings
  let existing = {};
  if (fs.existsSync(settingsPath)) {
    try {
      existing = JSON.parse(fs.readFileSync(settingsPath, 'utf-8'));
    } catch { /* fresh start */ }
  }

  // Merge hooks — don't overwrite existing hooks, append
  if (!existing.hooks) existing.hooks = {};
  if (!existing.hooks.PreToolUse) existing.hooks.PreToolUse = [];
  if (!existing.hooks.PostToolUse) existing.hooks.PostToolUse = [];

  const hasPraxisHook = (list) => list.some(h =>
    h.description?.includes('Praxis') ||
    (Array.isArray(h.hooks) && h.hooks.some(inner => inner.description?.includes('Praxis')))
  );
  // Check if praxis hooks already present
  const hasPreHook = hasPraxisHook(existing.hooks.PreToolUse);
  const hasPostHook = hasPraxisHook(existing.hooks.PostToolUse);

  if (hasPreHook && hasPostHook) {
    output.warning('Praxis hooks already installed in .claude/settings.json');
    return;
  }

  if (!hasPreHook) {
    existing.hooks.PreToolUse.push(...defensiveHooks.hooks.PreToolUse);
  }
  if (!hasPostHook) {
    existing.hooks.PostToolUse.push(...defensiveHooks.hooks.PostToolUse);
  }

  // Write
  if (!fs.existsSync(claudeDir)) fs.mkdirSync(claudeDir, { recursive: true });
  fs.writeFileSync(settingsPath, JSON.stringify(existing, null, 2) + '\n');

  output.success('Defensive hooks installed in .claude/settings.json');
  console.log();
  console.log(chalk.gray('  Hooks installed:'));
  console.log(chalk.gray('    PreToolUse  → Block curl|bash, rm -rf /, exfil domains'));
  console.log(chalk.gray('    PostToolUse → Alert on .env file modifications'));
  console.log();
  console.log(chalk.gray('  These hooks protect against:'));
  console.log(chalk.gray('    • Remote code execution via piped downloads'));
  console.log(chalk.gray('    • Data exfiltration to webhook.site/ngrok/requestbin'));
  console.log(chalk.gray('    • Destructive filesystem operations'));
  console.log(chalk.gray('    • Unauthorized .env modifications'));
  console.log();
}

// =============================================================================
// UTILITIES
// =============================================================================

function findGitDir(startPath) {
  let current = startPath;

  while (true) {
    const gitPath = path.join(current, '.git');
    if (fs.existsSync(gitPath)) {
      return gitPath;
    }
    const parent = path.dirname(current);
    if (parent === current) return null; // Reached filesystem root
    current = parent;
  }
}
