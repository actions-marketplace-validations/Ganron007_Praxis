/**
 * Checklist Command
 * =================
 *
 * Interactive launch-day security checklist.
 *
 * USAGE:
 *   praxis checklist              Interactive mode (prompts for each item)
 *   praxis checklist --no-interactive   Print checklist without prompts
 *
 * This walks you through the 10-point security checklist before launch.
 */

import chalk from 'chalk';
import readline from 'readline';
import { COMMAND_CHECKLIST } from '../utils/checklist-data.js';

// =============================================================================
// CHECKLIST ITEMS (canonical source: cli/utils/checklist-data.js, DES-09)
// =============================================================================

const CHECKLIST_ITEMS = COMMAND_CHECKLIST;

// =============================================================================
// MAIN CHECKLIST FUNCTION
// =============================================================================

export async function checklistCommand(options = {}) {
  console.log();
  console.log(chalk.cyan.bold('='.repeat(60)));
  console.log(chalk.cyan.bold('  Launch Day Security Checklist'));
  console.log(chalk.cyan.bold('='.repeat(60)));
  console.log();
  console.log(chalk.gray(`Complete these ${CHECKLIST_ITEMS.length} checks before going live.`));
  console.log(chalk.gray('Each one takes under 1 minute to verify.'));
  console.log();

  if (options.interactive === false) {
    // Non-interactive: just print the checklist
    printChecklist();
    return;
  }

  // Interactive mode
  await runInteractiveChecklist();
}

// =============================================================================
// NON-INTERACTIVE MODE
// =============================================================================

function printChecklist() {
  for (let i = 0; i < CHECKLIST_ITEMS.length; i++) {
    const item = CHECKLIST_ITEMS[i];
    const num = i + 1;

    console.log(chalk.white.bold(`${num}. [ ] ${item.title}`));
    console.log(chalk.gray(`   Check: ${item.check}`));
    console.log(chalk.yellow(`   Risk: ${item.risk}`));
    console.log(chalk.green(`   Fix: ${item.fix}`));
    console.log();
  }

  console.log(chalk.cyan('='.repeat(60)));
  console.log(chalk.gray('Copy this checklist or run with interactive mode:'));
  console.log(chalk.white('  npx praxis-sec checklist'));
  console.log(chalk.cyan('='.repeat(60)));
}

// =============================================================================
// INTERACTIVE MODE
// =============================================================================

async function runInteractiveChecklist() {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  // Buffer piped lines ahead of the questions: rl.question() drops any line
  // that arrives before its question is registered, so scripted/piped input
  // silently ended the checklist at item 2 with exit 0 (final-QA defect).
  // A queue preserves arrival order; EOF resolves as 'q' (pause) not a hang.
  const lineQueue = [];
  const lineWaiters = [];
  let inputClosed = false;
  rl.on('line', (line) => {
    if (lineWaiters.length > 0) lineWaiters.shift()(line);
    else lineQueue.push(line);
  });
  rl.on('close', () => {
    inputClosed = true;
    while (lineWaiters.length > 0) lineWaiters.shift()('q');
  });
  const nextAnswer = () => {
    if (lineQueue.length > 0) return Promise.resolve(lineQueue.shift());
    if (inputClosed) return Promise.resolve('q');
    return new Promise((resolve) => lineWaiters.push(resolve));
  };

  const results = [];

  console.log(chalk.gray('For each item, press:'));
  console.log(chalk.green('  y') + chalk.gray(' = Done/Verified'));
  console.log(chalk.yellow('  s') + chalk.gray(' = Skip for now'));
  console.log(chalk.red('  n') + chalk.gray(' = Not done (will show fix)'));
  console.log(chalk.gray('  q = Quit'));
  console.log();

  for (let i = 0; i < CHECKLIST_ITEMS.length; i++) {
    const item = CHECKLIST_ITEMS[i];
    const num = i + 1;

    console.log(chalk.cyan('-'.repeat(60)));
    console.log(chalk.white.bold(`\n${num}/${CHECKLIST_ITEMS.length}: ${item.title}\n`));
    console.log(chalk.gray(`How to check: ${item.check}`));
    console.log();

    process.stdout.write(chalk.white('Status? [y/s/n/q]: '));
    const answer = await nextAnswer();
    if (!process.stdin.isTTY) console.log(answer);

    if (answer.toLowerCase() === 'q') {
      console.log(chalk.yellow('\nChecklist paused. Run again to continue.'));
      rl.close();
      return;
    }

    if (answer.toLowerCase() === 'y') {
      results.push({ item, status: 'done' });
      console.log(chalk.green('\u2714 Marked as complete\n'));
    } else if (answer.toLowerCase() === 's') {
      results.push({ item, status: 'skipped' });
      console.log(chalk.yellow('\u2192 Skipped\n'));
    } else {
      results.push({ item, status: 'todo' });
      console.log();
      console.log(chalk.red('\u26a0 Risk: ') + item.risk);
      console.log(chalk.green('\u2192 Fix: ') + item.fix);
      console.log();
    }
  }

  rl.close();

  // Print summary
  printSummary(results);
}

function printSummary(results) {
  const done = results.filter(r => r.status === 'done').length;
  const skipped = results.filter(r => r.status === 'skipped').length;
  const todo = results.filter(r => r.status === 'todo').length;

  console.log();
  console.log(chalk.cyan('='.repeat(60)));
  console.log(chalk.cyan.bold('  Summary'));
  console.log(chalk.cyan('='.repeat(60)));
  console.log();
  console.log(chalk.green(`  \u2714 Completed: ${done}`));
  console.log(chalk.yellow(`  \u2192 Skipped: ${skipped}`));
  console.log(chalk.red(`  \u2718 Todo: ${todo}`));
  console.log();

  if (todo === 0 && skipped === 0) {
    console.log(chalk.green.bold('  \ud83d\ude80 You\'re ready to launch!'));
  } else if (todo > 0) {
    console.log(chalk.yellow('  Items still need attention:'));
    for (const r of results.filter(r => r.status === 'todo')) {
      console.log(chalk.red(`    \u2022 ${r.item.title}`));
    }
  }

  console.log();
  console.log(chalk.gray('  Tip: Security is ongoing. Schedule monthly reviews.'));
  console.log(chalk.cyan('='.repeat(60)));
}
