/**
 * Scan Results & State Directory Resolver
 * ========================================
 *
 * Ensures scanning a repository NEVER creates files or directories inside the
 * scanned target repository. All caches, score histories, playbooks, and default
 * reports are stored either in a user-selected `--out-dir` or inside Praxis's
 * gitignored `scan-results/` workspace (`PRAXIS_RESULTS_DIR` overrideable).
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function isDirWritable(dir) {
  try {
    fs.accessSync(dir, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Default root directory for externalized target scan results & caches.
 * Prefers `<PraxisRepo>/scan-results` when writable (covered by `.gitignore`),
 * falling back to `~/.praxis/results` for read-only global npm installs.
 */
export function getDefaultResultsRoot() {
  if (process.env.PRAXIS_RESULTS_DIR && process.env.PRAXIS_RESULTS_DIR.trim()) {
    return path.resolve(process.env.PRAXIS_RESULTS_DIR.trim());
  }
  const repoResults = path.join(PACKAGE_ROOT, 'scan-results');
  if (isDirWritable(repoResults) || isDirWritable(PACKAGE_ROOT)) {
    return repoResults;
  }
  return path.join(os.homedir(), '.praxis', 'results');
}

/**
 * Compute a deterministic, collision-resistant directory slug for a target path.
 */
export function getProjectSlug(targetRoot) {
  const raw = String(targetRoot || '.').trim();
  const isRemote = /^(?:https?:\/\/|ssh:\/\/|git:\/\/|git@[a-zA-Z0-9_.-]+:|(?:gh|github|gitlab):)/i.test(raw);
  if (isRemote) {
    const cleanName = (raw.match(/\/([a-zA-Z0-9_.-]+?)(?:\.git)?(?:\/)?$/)?.[1] || 'repo')
      .replace(/[^a-zA-Z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'repo';
    const hash = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 8);
    return `${cleanName}-${hash}`;
  }

  let resolved;
  try {
    resolved = fs.existsSync(raw)
      ? fs.realpathSync(path.resolve(raw))
      : path.resolve(raw);
  } catch {
    resolved = path.resolve(raw || '.');
  }
  const base = (path.basename(resolved) || 'project')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'project';
  const hash = crypto.createHash('sha256').update(resolved).digest('hex').slice(0, 8);
  return `${base}-${hash}`;
}

/**
 * Validate and resolve an optional user-selected output/report directory.
 * Rejects regular files so errors surface clearly before launching a scan.
 */
export function validateResultsDir(candidate) {
  if (candidate === null || candidate === undefined || String(candidate).trim() === '') {
    return { ok: true, dir: null };
  }
  const resolved = path.resolve(String(candidate).trim());
  try {
    if (fs.existsSync(resolved) && !fs.statSync(resolved).isDirectory()) {
      return { ok: false, error: 'report output path exists and is not a directory' };
    }
  } catch (err) {
    return { ok: false, error: `invalid report output directory: ${err.message}` };
  }
  return { ok: true, dir: resolved };
}

/**
 * Resolve `{ resultsRoot, slug, stateDir, reportsDir }` for scanning `targetRoot`.
 * - `stateDir`: always outside `targetRoot` (stores context cache, llm cache, history, playbook)
 * - `reportsDir`: `explicitOutDir` if provided, otherwise `stateDir`
 */
export function resolveScanDirs(targetRoot, explicitOutDir = null) {
  const resultsRoot = getDefaultResultsRoot();
  const slug = getProjectSlug(targetRoot);
  const stateDir = path.join(resultsRoot, slug);
  const validated = validateResultsDir(explicitOutDir);
  if (!validated.ok) {
    throw new Error(validated.error);
  }
  const reportsDir = validated.dir || stateDir;
  return { resultsRoot, slug, stateDir, reportsDir };
}

/**
 * Resolve a report file path:
 * - If user passed an absolute `--html` / `--sarif` / `-o`, honor it as-is.
 * - If user passed a relative path or left it default, place it inside `reportsDir`.
 */
export function resolveReportFilePath(reportsDir, fileOrDefault) {
  if (path.isAbsolute(fileOrDefault)) return fileOrDefault;
  return path.join(reportsDir, fileOrDefault);
}
