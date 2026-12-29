/**
 * Bounded job queue for the web UI.
 * ============================================================================
 *
 * Runs scans through the existing `Orchestrator` so the web UI never reimplements
 * detection — the numbers in the browser are the same numbers the CLI produces.
 *
 * Threat T7 (resource exhaustion): concurrency is capped and the queue length is
 * capped, because a scan is expensive (28 agents) and an untrusted local caller could
 * otherwise pile up work. Jobs live in memory; the report is what gets persisted, so // praxis-ignore AGENT_MEMORY_NO_EXPIRY — doc comment; JobQueue._trim() bounds retention to 50 finished jobs
 * restarting the server does not lose scan *results* the report already captured.
 */

import fs from 'fs';
import path from 'path';
import { EventEmitter } from 'events';
import { resolveScanDirs } from '../results-dir.js';
import { discoverProjectFiles, scanFileSecrets, compileExtraSecretPatterns } from '../scanner.js';
import { ThreatIntel } from '../../utils/threat-intel.js';
import { SECRET_PATTERNS } from '../../utils/patterns.js';
import { isGitUrl, cloneGitRepo } from '../git-clone.js';
import { displayPath } from '../paths.js';
import { render as renderOutput } from '../output/index.js';

export const MAX_CONCURRENCY = 2;
export const MAX_QUEUE = 16;
const JOB_RETENTION = 50; // keep the most recent N finished jobs for inspection

let seq = 0;

export class JobQueue extends EventEmitter {
  constructor({ concurrency = MAX_CONCURRENCY, runScan } = {}) {
    super();
    this.concurrency = Math.max(1, concurrency);
    this.maxQueue = MAX_QUEUE;
    this.runScan = runScan;
    this.jobs = [];
    this.pending = [];
    this.running = 0;
  }

  /**
   * Enqueues a scan for a registered project.
   * @returns {{ok:true, job:object} | {ok:false, error:string}}
   */
  enqueue(project, scanOptions = {}) {
    const queued = this.running + this.pending.length;
    if (queued >= this.maxQueue) {
      return { ok: false, error: `queue is full (max ${this.maxQueue} scans)` };
    }
    const job = {
      id: `job-${++seq}`,
      projectId: project.id,
      projectName: project.name,
      root: project.root,
      outputDir: project.outputDir || null,
      excludeTests: Boolean(scanOptions.excludeTests),
      status: 'queued',
      queuedAt: new Date().toISOString(),
      startedAt: null,
      finishedAt: null,
      progress: { done: 0, total: 0, current: null },
      result: null,
      error: null,
    };
    this.jobs.push(job);
    this.pending.push(job);
    this._emitUpdate(job);
    // Snapshot before draining: _drain() starts the job synchronously, so capturing
    // afterwards would hand the client a job already marked 'running' and make the
    // 'queued' state unobservable.
    const snapshot = this._public(job);
    this._drain();
    return { ok: true, job: snapshot };
  }

  get(id) {
    return this.jobs.find(j => j.id === id) || null;
  }

  /** All jobs, oldest first, as API-safe objects. */
  list() {
    return this.jobs.map(j => this._public(j));
  }

  cancel(id) {
    const job = this.get(id);
    if (!job) return { ok: false, error: 'unknown job' };
    if (job.status === 'running') {
      // The orchestrator is not abortable mid-scan; be honest rather than pretend.
      return { ok: false, error: 'scan already running and cannot be cancelled' };
    }
    if (job.status === 'queued') {
      this.pending = this.pending.filter(j => j.id !== id);
      job.status = 'cancelled';
      job.finishedAt = new Date().toISOString();
      this._emitUpdate(job);
      return { ok: true };
    }
    return { ok: false, error: `job is already ${job.status}` };
  }

  _public(job) {
    const { result, root: _root, outputDir: _outputDir, ...rest } = job;
    return {
      ...rest,
      hasResult: Boolean(result),
      savedReportDir: result?.savedReportDir || null,
      // Partial-scan honesty in job lists: a done job with failed agents must
      // not present identically to a complete scan.
      scanComplete: result ? result.scanComplete !== false : null,
      scanErrorCount: result?.scanErrors?.length || 0,
      intelStale: Boolean(result?.scanWarnings?.some(w => w.code === 'intel-stale')),
    };
  }

  _emitUpdate(job) {
    this.emit('update', this._public(job));
  }

  _drain() {
    while (this.running < this.concurrency && this.pending.length > 0) {
      const job = this.pending.shift();
      this._run(job);
    }
  }

  async _run(job) {
    this.running++;
    job.status = 'running';
    job.startedAt = new Date().toISOString();
    job.progress = { done: 0, total: 0, current: null };
    this._emitUpdate(job);

    try {
      if (typeof this.runScan !== 'function') {
        throw new Error('no scan runner configured');
      }
      const result = await this.runScan(job.root, progress => {
        // Real per-agent progress from the orchestrator hook. If the hook never fires
        // (no agents applicable), progress stays 0/0 rather than inventing a number.
        if (progress) {
          job.progress = {
            done: Number(progress.done) || 0,
            total: Number(progress.total) || 0,
            current: progress.agent || null,
          };
          this._emitUpdate(job);
        }
      }, { outputDir: job.outputDir, excludeTests: Boolean(job.excludeTests) });
      job.result = result;
      job.status = 'done';
      job.finishedAt = new Date().toISOString();
    } catch (err) {
      job.status = 'failed';
      job.error = err.message || String(err);
      job.finishedAt = new Date().toISOString();
    } finally {
      this.running--;
      this._emitUpdate(job);
      this._trim();
      this._drain();
    }
  }

  _trim() {
    // Bound memory: drop the oldest finished jobs past the retention window.
    const finished = this.jobs.filter(j => j.status !== 'running' && j.status !== 'queued');
    if (finished.length <= JOB_RETENTION) return;
    const drop = new Set(finished.slice(0, finished.length - JOB_RETENTION).map(j => j.id));
    this.jobs = this.jobs.filter(j => !drop.has(j.id));
  }
}

/**
 * Default scan runner: drives the real Orchestrator so the UI cannot drift from the CLI.
 * Returns the same shape the CLI's JSON output produces, enriched with score and grade.
 */
export async function runScanWithOrchestrator(rootPath, onProgress, options = {}) {
  const { stateDir, reportsDir } = resolveScanDirs(rootPath, options.outputDir || null);
  const excludeTests = Boolean(options.excludeTests);
  let gitClone = null;
  let scanRoot = rootPath;
  let targetType = 'local';
  if (isGitUrl(rootPath)) {
    targetType = 'git';
    gitClone = cloneGitRepo(rootPath, {
      depth: options.gitHistory ? 0 : 1,
      gitHistory: Boolean(options.gitHistory),
    });
    scanRoot = gitClone.tempDir;
  }

  try {
    const { buildOrchestratorAsync } = await import('../../agents/index.js');
    const orchestrator = await buildOrchestratorAsync(scanRoot, { quiet: true });

    // runAll returns { recon, findings, agentResults } — the same telemetry the CLI
    // report renders, so the UI cannot drift from `praxis scan`.
    // `quiet` must be passed to runAll itself, not just the builder: runAll reads its own
    // options object, so omitting it would print CLI spinners into the HTTP server's stdout.
    const { findings: agentFindings, agentResults, recon, skippedAgents } = await orchestrator.runAll(scanRoot, { // praxis-ignore AGENT_ESCALATED_PERMISSIONS — destructuring runAll()'s result; no permission handling
      quiet: true,
      excludeTests,
      isRemoteClone: Boolean(gitClone),
      onProgress: info => {
        if (typeof onProgress === 'function') onProgress(info);
      },
    });

    // Match CLI semantics (audit.js): an agent timeout/failure degrades the
    // scan to partial results with scanErrors surfaced — it must never discard
    // every other agent's findings. (Found live: SecGPT's AiInfraInventoryAgent
    // intermittently exceeds its per-agent timeout on multi-MB tokenizer/eval
    // files; the throw turned that into a total UI failure with no results.)
    const failedAgents = (agentResults || []).filter(agent => !agent.success);
    const scanComplete = failedAgents.length === 0;
    const scanErrors = failedAgents.map(agent => ({
      stage: 'agent',
      agent: agent.agent,
      message: agent.error || 'Agent failed',
    }));

    const files = await discoverProjectFiles(scanRoot, { includeTests: !excludeTests, upwardsIgnore: true });
    const secretFindings = [];
    let extraSecretPatterns = [];
    try { extraSecretPatterns = compileExtraSecretPatterns(ThreatIntel.getExtraSecretRules()); } catch { extraSecretPatterns = []; }
    const secretPatterns = extraSecretPatterns.length ? [...SECRET_PATTERNS, ...extraSecretPatterns] : undefined;
    for (const file of files) {
      for (const f of scanFileSecrets(file, { dedupBy: 'none', patterns: secretPatterns })) {
        secretFindings.push({
          source: 'Secret Scanner',
          file: displayPath(file, scanRoot),
          line: f.line,
          column: f.column,
          severity: f.severity,
          category: f.category || 'secrets',
          rule: f.patternName,
          title: f.patternName.replace(/_/g, ' '),
          description: f.description,
          matched: f.matched,
          confidence: f.confidence,
          evidenceTier: 'proven',
          fix: 'Move secret to an environment variable and rotate if exposed.',
        });
      }
    }

    const seen = new Set();
    const findings = [...secretFindings, ...(agentFindings || [])].filter(f => {
      const key = `${f.file || ''}:${f.line || 0}:${f.rule || ''}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    let score = 100;
    let grade = 'A';
    let categories = {};
    let standardsSummary = null;
    let scoreResult = null;
    try {
      const { ScoringEngine } = await import('../../agents/scoring-engine.js');
      const engine = new ScoringEngine();
      scoreResult = engine.compute(findings || []);
      if (scoreResult) {
        scoreResult.score = Math.round((scoreResult.score ?? 100) * 10) / 10;
        scoreResult.historyDir = stateDir;
        if (gitClone) scoreResult.displayName = gitClone.repoName;
        score = scoreResult.score;
        grade = scoreResult.grade?.letter || (typeof scoreResult.grade === 'string' ? scoreResult.grade : 'A');
        categories = Object.fromEntries(
          Object.entries(scoreResult.categories || {}).map(([cat, entry]) => {
            if (entry && typeof entry === 'object' && 'findings' in entry) {
              const { findings: _omitted, ...summary } = entry;
              return [cat, summary];
            }
            return [cat, entry];
          })
        );
        standardsSummary = scoreResult.standardsSummary || null;
        // Parity with audit.js: partial scans neither enter score history
        // nor render as complete HTML reports.
        scoreResult.scanComplete = scanComplete;
        scoreResult.scanErrors = scanErrors;
        if (scanComplete) engine.saveToHistory(scanRoot, scoreResult, null, { stateDir });
      }
    } catch {
      // fallback gracefully
    }

    const payload = {
      root: gitClone ? gitClone.repoName : (path.basename(scanRoot) || scanRoot || 'project'),
      targetType,
      ...(gitClone ? { repository: gitClone.displayUrl } : {}),
      agentCount: (agentResults || []).length,
      totalFindings: findings.length,
      scanComplete,
      scanErrors,
      scanWarnings: (() => {
        const s = ThreatIntel.getStaleness();
        const warnings = s.stale
          ? [{ code: 'intel-stale', message: s.neverUpdated ? 'Threat-intel feed has never been updated (seed-only enrichment)' : `Threat-intel feed is ${Math.max(0, Math.round(s.ageMs / 86_400_000))}d old` }]
          : [];
        // FEAT-03 fail-closed parity with audit.js/red-team.js: a rejected
        // remote ThreatPack signature must never be silent in the web UI.
        const tpWarning = ThreatIntel.getThreatPackSignatureWarning();
        if (tpWarning) warnings.push(tpWarning);
        return warnings;
      })(),
      skippedAgents: skippedAgents || [],
      agents: agentResults || [],
      agentResults: agentResults || [],
      tierCounts: scoreResult?.tierCounts || null,
      recon: recon || null,
      findings,
      score,
      grade,
      categories,
      standardsSummary,
      savedReportDir: reportsDir,
      scannedAt: new Date().toISOString(),
    };

    try {
      fs.mkdirSync(reportsDir, { recursive: true });
      fs.writeFileSync(path.join(reportsDir, 'praxis-report.json'), renderOutput('json', payload), 'utf8');
      if (scoreResult) {
        const { HTMLReporter } = await import('../../agents/html-reporter.js');
        const reporter = new HTMLReporter();
        reporter.generateToFile(scoreResult, findings, recon || {}, scanRoot, path.join(reportsDir, 'praxis-report.html'), agentResults || [], files.length);
      }
    } catch {
      // non-fatal if report disk write fails
    }

    return payload;
  } finally {
    if (gitClone) gitClone.cleanup();
  }
}
