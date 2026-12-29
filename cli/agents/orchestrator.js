/**
 * Agent Orchestrator
 * ==================
 *
 * Coordinates all security agents, deduplicates findings,
 * and produces a unified report.
 *
 * Features:
 * - Per-agent timeouts (default 30s, configurable via --timeout)
 * - Parallel execution with configurable concurrency (default 6)
 *
 * USAGE:
 *   const orchestrator = new Orchestrator();
 *   orchestrator.register(new InjectionTester());
 *   const results = await orchestrator.runAll(rootPath, options);
 */

import { logSwallowed } from '../core/errors.js';
import path from 'path';
import ora from 'ora';
import chalk from 'chalk';
import { normalizeFindingPaths } from '../core/paths.js';
import { deduplicateFindings } from './base-agent.js';
import { ReconAgent } from './recon-agent.js';
import { VerifierAgent } from './verifier-agent.js';
import { DeepAnalyzer } from './deep-analyzer.js';

// =============================================================================
// CONSTANTS
// =============================================================================

const DEFAULT_TIMEOUT = 30_000; // 30s per agent
const DEFAULT_CONCURRENCY = 6;

// =============================================================================
// ORCHESTRATOR
// =============================================================================

export class Orchestrator {
  constructor() {
    /** @type {import('./base-agent.js').BaseAgent[]} */
    this.agents = [];
    this.reconAgent = new ReconAgent();
    this.verifierAgent = new VerifierAgent();
  }

  /**
   * Register an agent for execution.
   */
  register(agent) {
    this.agents.push(agent);
    return this;
  }

  /**
   * Register multiple agents at once.
   */
  registerAll(agents) {
    for (const agent of agents) {
      this.register(agent);
    }
    return this;
  }

  /**
   * Run a single agent with a timeout.
   */
  async runAgent(agent, context, timeout) {
    // PERF-01: an agent may declare a longer budget (agent.timeoutMs, e.g.
    // GitHistoryScanner's 60s) — the granted budget is raised, never lowered,
    // relative to the caller's timeout. Each agent receives its own
    // AbortSignal (chained to any caller-supplied context.signal) so a
    // timeout kills cooperative children immediately instead of orphaning
    // them behind a lost Promise.race.
    const budget = Math.max(timeout || DEFAULT_TIMEOUT, agent.timeoutMs || 0);
    const controller = new AbortController();
    const parentSignal = context?.signal || null;
    let onParentAbort = null;
    if (parentSignal) {
      if (parentSignal.aborted) controller.abort();
      else {
        onParentAbort = () => controller.abort();
        parentSignal.addEventListener?.('abort', onParentAbort, { once: true });
      }
    }
    const agentContext = { ...context, signal: controller.signal };
    let timer;
    try {
      return await Promise.race([
        Promise.resolve().then(() => agent.analyze(agentContext)),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error(`timed out after ${budget / 1000}s`));
          }, budget);
        }),
      ]);
    } finally {
      clearTimeout(timer);
      if (onParentAbort) parentSignal.removeEventListener?.('abort', onParentAbort);
    }
  }

  /**
   * Run all registered agents against the codebase.
   *
   * @param {string} rootPath — Absolute path to the project root
   * @param {object} options  — { verbose, agents[], categories[], timeout, concurrency }
   * @returns {Promise<object>} — { recon, findings[], agentResults[] }
   */
  async runAll(rootPath, options = {}) {
    const absolutePath = path.resolve(rootPath);
    const timeout = options.timeout || DEFAULT_TIMEOUT;
    const concurrency = options.concurrency || DEFAULT_CONCURRENCY;

    // ── 1. Recon — map the attack surface ─────────────────────────────────────
    const quiet = options.quiet || false;
    const reconSpinner = quiet ? null : ora({ text: 'Mapping attack surface...', color: 'cyan' }).start();
    const recon = await this.reconAgent.analyze({ rootPath: absolutePath, options }); // praxis-ignore AGENT_ESCALATED_PERMISSIONS — calling ReconAgent.analyze(); no permission escalation
    if (reconSpinner) reconSpinner.succeed(chalk.green('Attack surface mapped'));

    // ── 2. Discover files once (shared across agents) ─────────────────────────
    const files = await this.reconAgent.discoverFiles(absolutePath, ['**/*'], {
      includeTests: options.includeTests !== false && !options.excludeTests,
    });

    // ── 3. Filter agents if specific ones requested ───────────────────────────
    let agentsToRun = this.agents;
    if (options.agents && options.agents.length > 0) {
      const requested = options.agents.map(a => a.toLowerCase());
      agentsToRun = this.agents.filter(a => {
        const name = a.name.toLowerCase();
        const cat = a.category.toLowerCase();
        return requested.some(r => name === r || name.includes(r) || cat === r);
      });
    }
    if (options.categories && options.categories.length > 0) {
      const requested = new Set(options.categories.map(c => c.toLowerCase()));
      agentsToRun = agentsToRun.filter(a => requested.has(a.category.toLowerCase()));
    }

    // ── 4. Build shared context ─────────────────────────────────────────────
    // sharedFindings allows cross-agent awareness: later agents can see
    // what earlier agents found (e.g., secrets agent finds a key,
    // supply-chain agent can check if it's committed to a public repo).
    const sharedFindings = [];
    const context = { rootPath: absolutePath, files, recon, options, sharedFindings };
    if (options.changedFiles) {
      context.changedFiles = options.changedFiles;
    }

    // ── 5. Run agents in parallel (chunked by concurrency) ──────────────────
    const agentResults = [];
    let allFindings = [];

    const spinner = quiet ? null : ora({
      text: `Running ${agentsToRun.length} agents in parallel...`,
      color: 'cyan'
    }).start();

    // Filter agents by framework relevance (shouldRun check). Skipped agents
    // are surfaced by name in the result — a scan must never silently imply
    // that all 28 agents ran when some were gated off for this target profile.
    const skippedAgentList = [];
    const relevantAgents = agentsToRun.filter(a => {
      const runs = typeof a.shouldRun === 'function' ? a.shouldRun(recon) : true;
      if (!runs) {
        skippedAgentList.push({
          agent: a.name,
          reason: 'shouldRun() returned false for this target profile',
        });
      }
      return runs;
    });
    const skippedAgents = skippedAgentList.length;

    for (let i = 0; i < relevantAgents.length; i += concurrency) {
      const chunk = relevantAgents.slice(i, i + concurrency);
      const settled = await Promise.allSettled(
        chunk.map(agent => this.runAgent(agent, context, timeout)) // praxis-ignore AGENT_RECURSIVE_INVOCATION — one agent invoking another by design, not self-recursion
      );

      for (let j = 0; j < chunk.length; j++) {
        const agent = chunk[j];
        const result = settled[j];

        if (result.status === 'fulfilled') {
          const findings = result.value;
          // Stamp provenance so reports/UI can separate findings per source
          // instead of one undifferentiated pool.
          for (const f of findings) {
            if (f && typeof f === 'object' && !f.source) f.source = agent.name;
          }
          agentResults.push({
            agent: agent.name,
            category: agent.category,
            findingCount: findings.length,
            success: true,
          });
          allFindings = allFindings.concat(findings);
          // Share findings with subsequent agents
          sharedFindings.push(...findings);
          // Optional progress hook: fires once per agent as it settles, so callers
          // that stream progress (e.g. the web UI) report real work rather than a
          // placeholder percentage. Optional so existing callers are unaffected.
          if (typeof options.onProgress === 'function') {
            try {
              options.onProgress({
                agent: agent.name,
                category: agent.category,
                done: agentResults.length,
                total: relevantAgents.length,
                findingCount: findings.length,
              });
            } catch (err) { logSwallowed(err, 'orchestrator:progress'); /* a progress listener must never break a scan */ }
          }
        } else {
          agentResults.push({
            agent: agent.name,
            category: agent.category,
            findingCount: 0,
            success: false,
            error: result.reason.message,
          });
          if (typeof options.onProgress === 'function') {
            try {
              options.onProgress({
                agent: agent.name,
                category: agent.category,
                done: agentResults.length,
                total: relevantAgents.length,
                findingCount: 0,
                success: false,
              });
            } catch (err) { logSwallowed(err, 'orchestrator:progress'); /* a progress listener must never break a scan */ }
          }
        }
      }
    }

    // Show results summary
    if (spinner) {
      const succeeded = agentResults.filter(a => a.success).length;
      const failed = agentResults.filter(a => !a.success).length;
      const totalFindings = allFindings.length;

      const skipNote = skippedAgents > 0 ? `, ${skippedAgents} skipped (not relevant)` : '';
      if (failed > 0) {
        spinner.warn(chalk.yellow(
          `${succeeded}/${relevantAgents.length} agents completed, ${failed} failed, ${totalFindings} finding(s)${skipNote}`
        ));
      } else {
        spinner.succeed(
          totalFindings === 0
            ? chalk.green(`${succeeded} agents: clean${skipNote}`)
            : chalk.yellow(`${succeeded} agents: ${totalFindings} finding(s)${skipNote}`)
        );
      }
    }

    // Show per-agent results when not in quiet mode
    if (!quiet) {
      for (const r of agentResults) {
        if (r.success) {
          const icon = r.findingCount === 0 ? chalk.green('  ✔') : chalk.yellow('  ⚠');
          const msg = r.findingCount === 0
            ? chalk.green(`${r.agent}: clean`)
            : chalk.yellow(`${r.agent}: ${r.findingCount} finding(s)`);
          console.log(`${icon} ${msg}`);
        } else {
          console.log(chalk.red(`  ✗ ${r.agent}: ${r.error}`));
        }
      }
    }

    // ── 6. Deduplicate ────────────────────────────────────────────────────────
    allFindings = this.deduplicate(allFindings);

    // ── 7. Second-pass verification (confirms or downgrades findings) ───────
    if (!options.skipVerifier) {
      const verifySpinner = quiet ? null : ora({ text: 'Verifying findings...', color: 'cyan' }).start();
      allFindings = this.verifierAgent.verify(allFindings, {
        ...options,
        verifyMedium: options.verifyMedium !== false,
      });
      const verified = allFindings.filter(f => f.verified === true).length;
      const downgraded = allFindings.filter(f => f.verified === false).length;
      if (verifySpinner) {
        verifySpinner.succeed(chalk.green(
          `Verified: ${verified} confirmed, ${downgraded} downgraded`
        ));
      }
    }

    // ── 8. Deep LLM analysis (optional, --deep flag) ───────────────────────
    // --no-ai / ai:false deterministically disables every LLM path, deep included.
    if (options.deep && options.ai !== false && !options.noAi) {
      const analyzer = DeepAnalyzer.create(absolutePath, {
        local: options.local,
        provider: options.provider,
        baseUrl: options.baseUrl,
        model: options.model,
        budgetCents: options.budget ?? 50,
        verbose: options.verbose,
        cache: options.llmCache || null,
      });

      if (analyzer) {
        const deepSpinner = quiet ? null : ora({ text: `Deep analysis with ${analyzer.provider.name}...`, color: 'cyan' }).start();
        try {
          allFindings = await analyzer.analyze(allFindings, { rootPath: absolutePath, recon });
          const stats = analyzer.getStats();
          if (deepSpinner) {
            if (stats.multiTier) {
              const providerName = analyzer.provider?.name || 'unknown';
              const cascade = stats.isAnthropic !== false ? 'Haiku→Sonnet→Opus' : `${providerName} (3-tier)`;
              const tierNote = stats.tier3Count > 0
                ? `, ${stats.tier3Count} escalated to tier-3`
                : stats.tier2Count > 0 ? `, ${stats.tier2Count} via tier-2` : '';
              const skipNote = stats.skippedCount > 0 ? `, ${stats.skippedCount} triaged away` : '';
              deepSpinner.succeed(chalk.green(
                `Deep analysis (${cascade}): ${stats.analyzedCount} analyzed${tierNote}${skipNote} (${stats.spentCents}¢)`
              ));
            } else {
              deepSpinner.succeed(chalk.green(
                `Deep analysis: ${stats.analyzedCount} findings analyzed (${stats.spentCents}¢)`
              ));
            }
          }
        } catch (err) {
          if (deepSpinner) deepSpinner.fail(chalk.yellow(`Deep analysis failed: ${err.message}`));
        }
      } else if (!quiet) {
        console.log(chalk.gray('  Deep analysis: no LLM provider found (set ANTHROPIC_API_KEY, MOONSHOT_API_KEY, or use --local)'));
      }
    }

    // ── 9. Context-aware confidence tuning ──────────────────────────────────
    allFindings = this.tuneConfidence(allFindings);

    // ── 9.5 Governance absence-audits (no-human-oversight, no-observability)
    try {
      const { runGovernanceAudits } = await import('./governance-audits.js');
      const governance = runGovernanceAudits({ rootPath: absolutePath, files, findings: allFindings });
      for (const f of governance) {
        if (f && typeof f === 'object' && !f.source) f.source = 'Governance Audits';
      }
      allFindings = allFindings.concat(governance);
    } catch (err) { logSwallowed(err, 'orchestrator:governance'); /* governance audits are additive — never break a scan */ }

    // ── 9.6 Evidence-tier stamping (ENG-03) ─────────────────────────────────
    // Every finding carries a canonical tier. Producers stamp explicitly
    // where they can (proven: dataflow/binary/structural/secrets;
    // advisory: governance absence audits); here we stamp the remainder:
    // VerifierAgent-confirmed → proven, governance → advisory, else the
    // heuristic default.
    for (const f of allFindings) {
      if (f.evidenceTier) continue;
      if (f.verified === true) f.evidenceTier = 'proven';
      else if (f.source === 'Governance Audits' || f.rule === 'NO_HUMAN_OVERSIGHT' || f.rule === 'NO_OBSERVABILITY') f.evidenceTier = 'advisory';
      else if (f.source === 'Secret Scanner') f.evidenceTier = 'proven';
      else f.evidenceTier = 'heuristic';
    }

    // ── 10. Sort by severity ──────────────────────────────────────────────────
    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    allFindings.sort((a, b) =>
      (sevOrder[a.severity] ?? 4) - (sevOrder[b.severity] ?? 4)
    );

    // ── 11. Render every path for display, once ────────────────────────────────
    // The terminal table, the HTML and JSON reports, CI annotations and SARIF all
    // read this same `finding.file`. An agent may legitimately report a file above
    // the scan root — MCP_SHADOW_CONFIG reads the developer's own
    // `~/.cursor/mcp.json`, which is the point of the finding. Left absolute, the
    // terminal printed `../../../../Users/<name>/.cursor/mcp.json` and the reports
    // printed `Users/<name>/.cursor/mcp.json`: the username leaked into output
    // that gets pasted into CI, and the path looked repo-relative while not
    // existing. `displayPath` makes it `~/.cursor/mcp.json` in every surface, and
    // identically on every machine, so a self-scan's finding identities do not
    // shift between developers. `fix` and `remediate` build their own absolute
    // paths, so no write is redirected by this.
    normalizeFindingPaths(allFindings, absolutePath);

    return { recon, findings: allFindings, agentResults, skippedAgents: skippedAgentList };
  }

  /**
   * Run only agents matching a specific category.
   */
  async runCategory(category, rootPath, options = {}) {
    return this.runAll(rootPath, { ...options, categories: [category] });
  }

  /**
   * Downgrade confidence for findings in test files, comments, docs, or examples.
   * Reduces false-positive noise since ScoringEngine applies confidence multipliers.
   */
  tuneConfidence(findings) {
    const TEST_PATH = /(?:__tests__|\.test\.|\.spec\.|\/test\/|\/tests\/|\/fixtures?\/)/i;
    const DOC_EXT = new Set(['.md', '.txt', '.rst', '.adoc', '.rdoc']);
    const EXAMPLE_PATH = /(?:\/examples?\/|\/samples?\/|\/demos?\/|\/fixtures?\/|\/mocks?\/)/i;
    const COMMENT_LINE = /^\s*(?:\/\/|#|\/?\*|<!--)/;

    for (const f of findings) {
      const ext = (f.file || '').match(/\.[^.]+$/)?.[0]?.toLowerCase() || '';

      // Findings in documentation files
      if (DOC_EXT.has(ext)) {
        f.confidence = 'low';
        continue;
      }

      // Findings in test files
      if (TEST_PATH.test(f.file || '')) {
        f.confidence = 'low';
        continue;
      }

      // Findings in example/sample/demo paths: high → medium
      if (EXAMPLE_PATH.test(f.file || '') && f.confidence === 'high') {
        f.confidence = 'medium';
        continue;
      }

      // Findings on comment lines
      if (f.matched && COMMENT_LINE.test(f.matched)) {
        f.confidence = 'low';
      }
    }

    return findings;
  }

  /**
   * Remove duplicate findings (same file + line + CWE/rule family — DES-06).
   */
  deduplicate(findings) {
    return deduplicateFindings(findings);
  }
}

export default Orchestrator;
