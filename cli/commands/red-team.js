/**
 * Red Team Command
 * =================
 *
 * Run all security agents against the codebase.
 * This is the main entry point for the multi-agent security audit.
 *
 * USAGE:
 *   npx praxis-sec scan ai [path]           Full multi-agent audit
 *   npx praxis-sec scan ai . --agents injection,auth  Run specific agents
 *   npx praxis-sec scan ai . --json         JSON output
 *   npx praxis-sec scan ai . --html report.html  Generate HTML report
 *   npx praxis-sec scan ai . --sarif        SARIF output
 */

import fs from 'fs';
import path from 'path';
import { renderFindingsSARIF } from '../core/output/sarif.js';
import { redactFinding } from '../core/output/redact.js';
import { validateDir } from '../core/fs.js';
import chalk from 'chalk';
import ora from 'ora';
import { displayPath } from '../core/paths.js';
import { buildOrchestratorAsync } from '../agents/index.js';
import { deduplicateFindings } from '../agents/base-agent.js';
import { SwarmOrchestrator } from '../agents/swarm-orchestrator.js';
import { ReconAgent } from '../agents/recon-agent.js';
import { ScoringEngine } from '../agents/scoring-engine.js';
import { PolicyEngine } from '../agents/policy-engine.js';
import { HTMLReporter } from '../agents/html-reporter.js';
import { SBOMGenerator } from '../agents/sbom-generator.js';
import { runWholeFileReview } from '../agents/llm-arch-reviewer.js';
import { ThreatIntel } from '../utils/threat-intel.js';
import { CacheManager } from '../utils/cache-manager.js';
import { autoDetectProvider } from '../providers/llm-provider.js';
import { runDepsAudit } from './deps.js';
import * as output from '../utils/output.js';
import { printBanner } from '../utils/output.js';
import { resolveScanDirs, resolveReportFilePath } from '../core/results-dir.js';

export async function redTeamCommand(targetPath = '.', options = {}) {
  // Any of these formats owns stdout; decorative output must not follow it.
  const machineOutput = !!(options.json || options.sarif || options.html || options.sbom);

  const absolutePath = validateDir(targetPath, { exitOnMissing: false });
  if (!absolutePath) {
    const resolved = path.resolve(targetPath || '.');
    const errMsg = !fs.existsSync(resolved)
      ? `Path does not exist: ${resolved}`
      : `Target must be a directory: ${resolved}`;
    if (options.json) {
      console.log(JSON.stringify({ scanComplete: false, target: resolved, error: errMsg }, null, 2));
    } else {
      output.error(errMsg);
    }
    process.exitCode = 1;
    return;
  }

  let scanDirs;
  try {
    scanDirs = resolveScanDirs(absolutePath, options.outDir || options.resultsDir || null);
  } catch (err) {
    if (options.json) {
      console.log(JSON.stringify({ scanComplete: false, target: absolutePath, error: err.message }, null, 2));
    } else {
      output.error(`Invalid report output directory: ${err.message}`);
    }
    process.exitCode = 1;
    return;
  }
  const { stateDir, reportsDir } = scanDirs;
  const cache = new CacheManager(absolutePath, { stateDir });

  if (!machineOutput) console.log();
  let findings;
  let skippedAgents = [];
  let recon;
  let agentResults;

  // ── 1a. Swarm mode (parallel execution via best available provider) ────────
  if (options.swarm) {
    if (!machineOutput) {
      printBanner();
      output.header('AI Swarm Mode');
      console.log();
    }

    const swarm = SwarmOrchestrator.create(absolutePath, {
      provider: options.provider,
      baseUrl: options.baseUrl,
      local: options.local,
      model: options.model,
      verbose: options.verbose,
      budgetCents: options.budget ?? 200,
    });

    if (!swarm) {
      output.error('Swarm mode requires an LLM provider. Configure OPENAI_API_KEY (or another provider key / OPENAI_BASE_URL) in .env, or pass --provider / --local.');
      process.exitCode = 1;
      return;
    }

    const reconSpinner = machineOutput ? null : ora({ text: 'Mapping attack surface...', color: 'cyan' }).start();
    const reconAgent = new ReconAgent();
    const reconResult = await reconAgent.analyze({ rootPath: absolutePath });
    recon = Array.isArray(reconResult) ? {} : reconResult;
    const files = await reconAgent.discoverFiles(absolutePath);
    if (reconSpinner) reconSpinner.succeed(chalk.green('Attack surface mapped'));

    const providerLabel = swarm.provider?.name || 'AI';
    const swarmSpinner = machineOutput ? null : ora({ text: `Deploying ${chalk.cyan('28 swarm agents')} via ${providerLabel}...`, color: 'cyan' }).start();
    try {
      findings = await swarm.run(absolutePath, recon, files);
      if (swarmSpinner) swarmSpinner.succeed(chalk.green(`Swarm complete — ${findings.length} finding(s)`));
    } catch (err) {
      if (swarmSpinner) swarmSpinner.fail(chalk.red(`Swarm failed: ${err.message}`));
      else output.error(`Swarm failed: ${err.message}`);
      process.exitCode = 1;
      return;
    }

    agentResults = [{ agent: 'SwarmOrchestrator', category: 'swarm', findingCount: findings.length, success: !swarm.budgetExceeded, ...(swarm.budgetExceeded ? { error: `Swarm budget exceeded (estimated ${swarm.estimatedSpendCents}¢)` } : {}) }];

  } else {
    // ── 1b. Standard local orchestration ───────────────────────────────────
    if (!machineOutput) {
      printBanner();
      output.header('Multi-Agent Security Audit');
      console.log();
    }

    const orchestrator = await buildOrchestratorAsync(absolutePath, { quiet: machineOutput || options.quiet });

    const agentFilter = options.agents
      ? options.agents.split(',').map(a => a.trim())
      : null;

    const orchestratorOpts = {
      quiet: machineOutput || options.quiet,
      verbose: options.verbose,
      agents: agentFilter,
    };
    if (options.deep) orchestratorOpts.deep = true;
    if (options.cache !== false) orchestratorOpts.llmCache = cache;
    if (options.noAi || options.ai === false) orchestratorOpts.noAi = true;
    if (options.local) orchestratorOpts.local = true;
    if (options.model) orchestratorOpts.model = options.model;
    if (options.provider) orchestratorOpts.provider = options.provider;
    if (options.baseUrl) orchestratorOpts.baseUrl = options.baseUrl;
    if (options.budget) orchestratorOpts.budget = options.budget;
    if (options.hygiene) orchestratorOpts.hygiene = true;

    const results = await orchestrator.runAll(absolutePath, orchestratorOpts); // praxis-ignore — orchestrator result, not LLM output triggering actions
    ({ recon, findings, agentResults } = results);
    skippedAgents = results.skippedAgents || [];
  }

  // ── 2. Dependency audit ─────────────────────────────────────────────────────
  let depVulns = [];
  let depError = null;
  if (options.deps !== false) {
    const depSpinner = machineOutput ? null : ora({ text: 'Auditing dependencies...', color: 'cyan' }).start();
    try {
      const depResult = await runDepsAudit(absolutePath);
      depVulns = depResult.vulns || [];
      if (depResult.error) depError = depResult.error;
      if (depSpinner) {
        depSpinner.succeed(
          depVulns.length === 0
            ? chalk.green('Dependencies: clean')
            : chalk.yellow(`Dependencies: ${depVulns.length} CVE(s)`)
        );
      }
    } catch (err) {
      depError = err.message;
      if (depSpinner) depSpinner.succeed(chalk.gray('Dependencies: skipped'));
    }
  }

  // ── 3. Apply policy ─────────────────────────────────────────────────────────
  const policy = PolicyEngine.load(absolutePath);
  // Dedupe unconditionally (orchestrator already does; swarm findings are
  // not deduped upstream and must not reach scoring duplicated).
  let filteredFindings = deduplicateFindings(policy.applyPolicy(findings));
  // Normalize to project-relative paths once (swarm findings carry resolved
  // absolute paths) so JSON/SARIF output and LLM cache keys match scan full.
  for (const f of filteredFindings) {
    if (f && f.file) f.file = displayPath(f.file, absolutePath);
  }
  if (options.swarm) {
    for (const f of filteredFindings) {
      if (f && !f.source) f.source = 'SwarmOrchestrator';
    }
  }

  // ── 4. Whole-file LLM architectural review (--review) + AI classification ──
  // Suppression accounting mirrors audit.js (scan full): every DeepAnalyzer or
  // classifier false positive is recorded exactly once — suppressed under
  // --apply-ai-fp (aiSuppressedFindings), otherwise retained with an
  // `aiAdvisory: 'likely_false_positive'` annotation (METH-02, AI-REV-01).
  let aiSuppressedFindings = [];
  let aiStats = {
    mode: (options.ai === false || options.noAi) ? 'no-ai' : 'local-only',
    provider: null,
    evaluatedCount: 0,
    skippedDueToLimit: 0,
    suppressedFalsePositiveCount: 0,
    advisoryFalsePositiveCount: 0,
  };
  if (options.ai !== false && !options.noAi) {
    const provider = autoDetectProvider(absolutePath, {
      provider: options.provider,
      baseUrl:  options.baseUrl,
      model:    options.model,
      local:    options.local,
    });
    if (provider) {
      aiStats.mode = 'llm';
      aiStats.provider = provider.name;
    }
    if (provider && options.review) {
      const reviewSpinner = machineOutput ? null : ora({ text: `LLM whole-file review (${provider.name})...`, color: 'cyan' }).start();
      const reviewFiles = await new ReconAgent().discoverFiles(absolutePath);
      const reviewRes = await runWholeFileReview({ files: reviewFiles, rootPath: absolutePath, provider, maxFiles: options.reviewLimit || 6, budgetCents: options.budget ?? null });
      aiStats.reviewStats = reviewRes.stats;
      if (reviewRes.findings.length > 0) {
        filteredFindings = deduplicateFindings([...filteredFindings, ...policy.applyPolicy(reviewRes.findings)]);
        for (const f of filteredFindings) {
          if (f && f.file) f.file = displayPath(f.file, absolutePath);
        }
      }
      if (reviewSpinner) {
        reviewSpinner.succeed(chalk.green(`Whole-file review complete (${reviewRes.stats.filesReviewed} file(s), ${reviewRes.findings.length} finding(s))`));
      }
    }
    if (provider && filteredFindings.length > 0) {
      // Mirror audit.js: cache partition first, then prioritize uncached by
      // severity and classify up to --ai-limit (default 100) instead of
      // silently skipping classification above 50. Findings without
      // file/line (possible swarm records) cannot be matched back by id and
      // are excluded from classification rather than colliding.
      const llmTag = `${provider.name}:${provider.model || ''}`;
      let cachedCount = 0;
      // METH-02: LLM-discovered findings (--review/--swarm) are never
      // submitted to the same-run classifier (mirrors audit.js).
      const classifiableFindings = filteredFindings.filter(f =>
        f.source !== 'LLM Whole-File Review' && f.source !== 'SwarmOrchestrator');
      let uncachedFindings = classifiableFindings;
      if (options.cache !== false) {
        try {
          const llmCache = cache.loadLLMClassifications();
          uncachedFindings = [];
          for (const finding of classifiableFindings) {
            const cached = llmCache[cache.getLLMCacheKey(finding, llmTag)];
            if (cached) {
              finding.aiClassification = cached.classification;
              finding.aiReason = cached.reason;
              finding.aiFix = cached.fix;
              cachedCount++;
            } else {
              uncachedFindings.push(finding);
            }
          }
        } catch { uncachedFindings = classifiableFindings; }
      }
      aiStats.cachedCount = cachedCount;

      const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      const aiLimit = options.aiLimit || 100;
      const prioritized = [...uncachedFindings].sort((a, b) => (SEV_RANK[a.severity] ?? 5) - (SEV_RANK[b.severity] ?? 5));
      const toClassify = prioritized.slice(0, aiLimit).filter(f => f.file && f.line);
      aiStats.skippedDueToLimit = Math.max(0, prioritized.length - toClassify.length);
      // evaluatedCount is only advanced after classification actually
      // succeeds (below); failures record classificationError instead.
      const aiSpinner = machineOutput ? null : ora({ text: `Classifying ${toClassify.length} finding(s) with ${provider.name}...`, color: 'cyan' }).start();
      try {
        const rawClassifications = toClassify.length > 0 ? await provider.classify(toClassify) : [];
        const classifications = Array.isArray(rawClassifications) ? rawClassifications : [];
        const newCacheEntries = {};
        for (const cl of classifications) {
          const finding = toClassify.find(f => `${f.file}:${f.line}` === cl.id);
          if (finding) {
            finding.aiClassification = cl.classification;
            finding.aiReason = cl.reason;
            finding.aiFix = cl.fix;
            if (options.cache !== false) {
              newCacheEntries[cache.getLLMCacheKey(finding, llmTag)] = {
                classification: cl.classification,
                reason: cl.reason,
                fix: cl.fix,
                cachedAt: new Date().toISOString(),
              };
            }
          }
        }
        if (options.cache !== false && Object.keys(newCacheEntries).length > 0) {
          try { cache.saveLLMClassifications(newCacheEntries); } catch { /* best-effort */ }
        }
        aiStats.evaluatedCount = cachedCount + toClassify.filter(f => f.aiClassification).length;
        if (aiSpinner) aiSpinner.succeed(chalk.green(`AI classification complete (${provider.name})`));
      } catch (err) {
        aiStats.classificationError = err.message;
        if (aiSpinner) aiSpinner.fail(chalk.yellow(`AI classification failed: ${err.message}`));
      }
    }

    // METH-02 (mirrors audit.js): record classifier / DeepAnalyzer false
    // positives exactly once. Default: annotate `aiAdvisory` and retain in
    // scoring/SARIF. `--apply-ai-fp`: suppress before scoring.
    // `--keep-ai-fp`: retain without annotation (backwards-compatible).
    // LLM-discovered findings (--review/--swarm) are never annotated or
    // suppressed by same-run verdicts.
    const isAiFalsePositive = (f) =>
      String(f.aiClassification || '').toUpperCase() === 'FALSE_POSITIVE'
      || String(f.deepAnalysis?.exploitability || f.deepAnalysis?.verdict || '').toLowerCase() === 'false_positive'
      || f.deepAnalysis?.triage === 'skip';
    const isLlmDiscovered = (f) =>
      f.source === 'LLM Whole-File Review' || f.source === 'SwarmOrchestrator';
    if (options.deep) {
      const deepEvaluated = filteredFindings.filter(f => f.deepAnalysis).length;
      if (deepEvaluated > aiStats.evaluatedCount) aiStats.evaluatedCount = deepEvaluated;
    }
    if (!options.keepAiFp && options.applyAiFp) {
      const kept = [];
      for (const f of filteredFindings) {
        if (isAiFalsePositive(f) && !isLlmDiscovered(f)) aiSuppressedFindings.push(f);
        else kept.push(f);
      }
      filteredFindings = kept;
      aiStats.suppressedFalsePositiveCount = aiSuppressedFindings.length;
      if (aiSuppressedFindings.length > 0 && !machineOutput) {
        console.log(chalk.gray(`  AI filter: ${aiSuppressedFindings.length} false positive(s) suppressed from score (--apply-ai-fp)`));
      }
    } else if (!options.keepAiFp) {
      let advisoryCount = 0;
      for (const f of filteredFindings) {
        if (isAiFalsePositive(f) && !isLlmDiscovered(f)) {
          f.aiAdvisory = 'likely_false_positive';
          advisoryCount++;
        }
      }
      aiStats.advisoryFalsePositiveCount = advisoryCount;
      aiStats.suppressedFalsePositiveCount = 0;
      if (advisoryCount > 0 && !machineOutput) {
        console.log(chalk.gray(`  AI advisory: ${advisoryCount} finding(s) annotated likely_false_positive (pass --apply-ai-fp to suppress)`));
      }
    }
  }

  // ── 5. Score ────────────────────────────────────────────────────────────────
  const scoringEngine = new ScoringEngine();
  const scoreResult = scoringEngine.compute(filteredFindings, depVulns);
  scoreResult.aiStats = aiStats;
  scoreResult.aiSuppressedFindings = aiSuppressedFindings;
  scoreResult.skippedAgents = skippedAgents;
  // Partial scans must not masquerade as complete (parity with audit.js):
  // failed agents or a failed deps audit make the scan incomplete, skip the
  // history write, and force a failing exit code below.
  const failedAgents = (agentResults || []).filter(a => !a.success);
  scoreResult.scanComplete = failedAgents.length === 0 && !depError;
  const intelStalenessRt = ThreatIntel.getStaleness();
  scoreResult.scanWarnings = intelStalenessRt.stale
    ? [{ code: 'intel-stale', message: intelStalenessRt.neverUpdated ? 'Threat-intel feed has never been updated (seed-only enrichment) — run: praxis intel update' : `Threat-intel feed is ${Math.max(0, Math.round(intelStalenessRt.ageMs / 86_400_000))}d old — run: praxis intel update` }]
    : [];
  // FEAT-03: surface rejected remote ThreatPack signatures (parity with audit.js).
  const tpWarningRt = ThreatIntel.getThreatPackSignatureWarning();
  if (tpWarningRt) scoreResult.scanWarnings.push(tpWarningRt);
  scoreResult.scanErrors = [
    ...failedAgents.map(a => ({ stage: 'agent', agent: a.agent, message: a.error || 'Agent failed' })),
    ...(depError ? [{ stage: 'deps', message: depError }] : []),
  ];
  scoreResult.historyDir = stateDir;
  if (scoreResult.scanComplete) scoringEngine.saveToHistory(absolutePath, scoreResult, null, { stateDir });

  // ── 6. Output ───────────────────────────────────────────────────────────────
  if (options.json) {
    outputJSON(scoreResult, filteredFindings, recon, agentResults);
  } else if (options.sarif) {
    outputSARIF(filteredFindings, absolutePath);
  } else if (!options.html) {
    printResults(scoreResult, filteredFindings, recon, agentResults, depVulns, absolutePath);
  }

  if (options.html) {
    const reporter = new HTMLReporter();
    const rawHtmlOpt = typeof options.html === 'string' ? options.html : null;
    const htmlPath = rawHtmlOpt
      ? ((options.outDir || options.resultsDir) ? resolveReportFilePath(reportsDir, rawHtmlOpt) : rawHtmlOpt)
      : path.join(reportsDir, 'praxis-report.html');
    fs.mkdirSync(path.dirname(path.resolve(htmlPath)), { recursive: true });
    reporter.generateToFile(scoreResult, filteredFindings, recon, absolutePath, htmlPath, agentResults);
    if (options.json || options.sarif) {
      console.error(chalk.green(`  ✔ HTML report saved to ${htmlPath}`));
    } else {
      output.success(`HTML report saved to ${htmlPath}`);
    }
  }

  // ── 7. SBOM (if requested) ──────────────────────────────────────────────────
  if (options.sbom) {
    const sbomGen = new SBOMGenerator();
    const rawSbomOpt = typeof options.sbom === 'string' ? options.sbom : null;
    const sbomPath = rawSbomOpt
      ? ((options.outDir || options.resultsDir) ? resolveReportFilePath(reportsDir, rawSbomOpt) : rawSbomOpt)
      : path.join(reportsDir, 'sbom.json');
    fs.mkdirSync(path.dirname(path.resolve(sbomPath)), { recursive: true });
    sbomGen.generateToFile(absolutePath, sbomPath);
    if (!machineOutput) output.success(`SBOM saved to ${sbomPath}`);
  }

  // ── 8. Policy evaluation ────────────────────────────────────────────────────
  const violations = policy.evaluate(scoreResult, filteredFindings, {
    agentResults,
    depsRun: options.deps !== false,
    secretsRun: true,
    depVulns,
  });
  if (!machineOutput && violations.length > 0) {
    console.log();
    console.log(chalk.red.bold('  Policy Violations:'));
    for (const v of violations.slice(0, 10)) {
      console.log(chalk.red(`    ✗ ${v.message}`));
    }
    if (violations.length > 10) {
      console.log(chalk.gray(`    ... and ${violations.length - 10} more`));
    }
  }

  // ── 9. Trend ────────────────────────────────────────────────────────────────
  // Suppressed for machine output. `scan ai . --sarif > results.sarif` must
  // produce a parseable file; printing a trend line after the SARIF document
  // corrupts it, and `audit.js` already guards the same way via `machineOutput`.
  if (!machineOutput) {
    const trend = scoringEngine.getTrend(absolutePath, scoreResult.score, { stateDir });
    if (trend) {
      const arrow = trend.diff > 0 ? chalk.green('↑') : trend.diff < 0 ? chalk.red('↓') : chalk.gray('→');
      console.log();
      console.log(chalk.gray(`  Trend: ${trend.previousScore} → ${trend.currentScore} ${arrow} (${trend.diff > 0 ? '+' : ''}${trend.diff})`));
    }

    console.log();
  }

  // Exit code — incomplete scans fail regardless of score (parity with audit.js)
  process.exitCode = scoreResult.scanComplete && scoreResult.score >= 75 ? 0 : 1;
}

// =============================================================================
// OUTPUT FORMATTERS
// =============================================================================

function printResults(scoreResult, findings, recon, agentResults, depVulns, rootPath) { // praxis-ignore
  const GRADE_COLOR = { A: chalk.green.bold, B: chalk.cyan.bold, C: chalk.yellow.bold, D: chalk.red, F: chalk.red.bold };
  const SEV_COLOR = { critical: chalk.red.bold, high: chalk.yellow, medium: chalk.blue, low: chalk.gray };

  // ── Score ───────────────────────────────────────────────────────────────────
  console.log();
  const gradeColor = GRADE_COLOR[scoreResult.grade.letter] || chalk.white;
  const scoreColor = scoreResult.score >= 75 ? chalk.green.bold : scoreResult.score >= 60 ? chalk.yellow.bold : chalk.red.bold;

  console.log(
    chalk.white.bold('  Security Score: ') +
    scoreColor(`${scoreResult.score}/100 `) +
    gradeColor(scoreResult.grade.letter) +
    chalk.gray(` — ${scoreResult.grade.label}`)
  );
  console.log(chalk.cyan('  ' + '─'.repeat(58)));
  console.log();

  // ── Category breakdown ──────────────────────────────────────────────────────
  for (const [, cat] of Object.entries(scoreResult.categories)) {
    const count = Object.values(cat.counts).reduce((a, b) => a + b, 0);
    const icon = count === 0 ? chalk.green('✔') : chalk.red('✘');
    const status = count === 0 ? chalk.green('clean') : chalk.red(`${count} issue(s)`);
    const deduction = cat.deduction > 0 ? chalk.red(`-${cat.deduction} pts`) : chalk.gray('+0');
    console.log(`  ${icon}  ${chalk.white.bold(cat.label.padEnd(22))} ${status.padEnd(25)} ${deduction}`);
  }

  // Dependencies row
  const depCount = depVulns.length;
  const depIcon = depCount === 0 ? chalk.green('✔') : chalk.red('✘');
  console.log(`  ${depIcon}  ${chalk.white.bold('Dependencies'.padEnd(22))} ${depCount === 0 ? chalk.green('clean') : chalk.red(`${depCount} CVE(s)`)}`);

  // ── Top findings ────────────────────────────────────────────────────────────
  if (findings.length > 0) {
    console.log();
    console.log(chalk.yellow.bold(`  Top Findings (${Math.min(findings.length, 20)} of ${findings.length})`));
    console.log(chalk.yellow('  ' + '─'.repeat(58)));

    for (const f of findings.slice(0, 20)) {
      const relFile = displayPath(f.file, rootPath);
      const sevColor = SEV_COLOR[f.severity] || chalk.white;
      const aiTag = f.aiClassification === 'FALSE_POSITIVE'
        ? chalk.gray(' [FP]')
        : f.aiClassification === 'REAL' ? chalk.red(' [REAL]') : '';

      console.log(`  ${sevColor(`[${f.severity.toUpperCase()}]`.padEnd(12))} ${chalk.white(`${relFile}:${f.line}`)}${aiTag}`);
      console.log(`  ${chalk.gray('           ')} ${f.title || f.rule}`);
      if (f.aiFix || f.fix) {
        console.log(`  ${chalk.gray('     Fix:')} ${chalk.green((f.aiFix || f.fix).slice(0, 80))}`);
      }
    }
  }

  // ── Attack surface summary ──────────────────────────────────────────────────
  if (recon) {
    console.log();
    console.log(chalk.cyan('  Attack Surface:'));
    if (recon.frameworks?.length) console.log(chalk.gray(`    Frameworks:  ${recon.frameworks.join(', ')}`));
    if (recon.databases?.length) console.log(chalk.gray(`    Databases:   ${recon.databases.join(', ')}`));
    if (recon.authPatterns?.length) console.log(chalk.gray(`    Auth:        ${recon.authPatterns.join(', ')}`));
    if (recon.apiRoutes?.length) console.log(chalk.gray(`    API Routes:  ${recon.apiRoutes.length} discovered`));
  }

  // ── Next steps ──────────────────────────────────────────────────────────────
  if (findings.length > 0) {
    console.log();
    console.log(chalk.yellow.bold('  Next steps:'));
    console.log(chalk.gray('    1. Review and fix findings above'));
    console.log(chalk.gray('    2. Run again: ') + chalk.cyan('npx praxis-sec scan ai .'));
    console.log(chalk.gray('    3. Generate report: ') + chalk.cyan('npx praxis-sec scan ai . --html report.html'));
    console.log(chalk.gray('    4. Set policy: ') + chalk.cyan('npx praxis-sec project policy init'));
  } else {
    console.log();
    output.success('All agents report clean — safe to ship!');
  }

  console.log(chalk.cyan('  ' + '═'.repeat(58)));
}

// deduplicateFindings imported from base-agent.js (DES-06: file+line+CWE family).

function outputJSON(scoreResult, findings, recon, agentResults) {
  const failedAgents = (agentResults || []).filter(a => a && a.success === false);
  console.log(JSON.stringify({
    scanComplete: scoreResult.scanComplete !== false,
    scanErrors: scoreResult.scanErrors || failedAgents.map(a => ({ stage: 'agent', agent: a.agent, message: a.error || 'Agent failed' })),
    scanWarnings: scoreResult.scanWarnings || [],
    score: scoreResult.score,
    grade: scoreResult.grade.letter,
    gradeLabel: scoreResult.grade.label,
    totalFindings: findings.length,
    categories: Object.fromEntries(
      Object.entries(scoreResult.categories).map(([k, v]) => [k, {
        label: v.label,
        findingCount: Object.values(v.counts).reduce((a, b) => a + b, 0),
        deduction: v.deduction,
        counts: v.counts,
      }])
    ),
    // Spread (not whitelist) so enrichment attached by ScoringEngine —
    // standards, agenticRisk, confidence, cwe — reaches JSON consumers,
    // matching the full-audit formatter (cli/core/output/json.js). A
    // field whitelist here silently dropped `standards` from scan-ai JSON
    // while SARIF/HTML kept it (E2E defect, 2026-12-12).
    findings: findings.map(f => redactFinding({ ...f })),
    recon,
    agents: agentResults,
    skippedAgents: scoreResult.skippedAgents || [],
    ...(scoreResult.aiStats ? { aiStats: scoreResult.aiStats } : {}),
    ...(Array.isArray(scoreResult.aiSuppressedFindings) && scoreResult.aiSuppressedFindings.length > 0
      ? {
        aiSuppressedFindings: scoreResult.aiSuppressedFindings.map(f => ({
          file: f.file,
          line: f.line,
          severity: f.severity,
          rule: f.rule,
          title: f.title,
          aiClassification: f.aiClassification || f.deepAnalysis?.exploitability || f.deepAnalysis?.verdict || 'false_positive',
          ...(f.aiReason ? { aiReason: f.aiReason } : {}),
        })),
      }
      : {}),
  }, null, 2));
}

/**
 * SARIF for GitHub Code Scanning.
 *
 * Delegates to the shared serializer in `cli/core/output/sarif.js`; this was
 * a private copy hardcoding a driver version of `4.0.0` and carrying no
 * `security-severity`.
 */
function outputSARIF(findings, rootPath) {
  console.log(renderFindingsSARIF(findings, { rootPath }));
}
