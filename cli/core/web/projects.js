/**
 * Project registry for the web UI.
 * ============================================================================
 *
 * The security-relevant decision (threats T2/T3 in docs/design/WEB-UI.md): the browser
 * never sends a filesystem path.
 *
 * A client-supplied path would let any caller ask the server to scan `/`, read a home
 * directory, or enumerate the host — turning "scan my code" into arbitrary file
 * disclosure. So an operator registers projects here, by path, through the CLI or an
 * explicit API call, and the API thereafter addresses projects by **id** only.
 *
 * Each registered path is resolved once and pinned, so a symlink swapped afterwards
 * cannot silently redirect a scan somewhere else.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { validateResultsDir, resolveScanDirs } from '../results-dir.js';
import { isGitUrl, parseGitUrl } from '../git-clone.js';

/** Hard ceiling so a runaway caller cannot fill the registry. */
export const MAX_PROJECTS = 64;

export function registryDir() {
  // Overridable so tests (and sandboxed runs) do not write into the real home
  // directory. Defaults to ~/.praxis/web, which is outside any scanned project so a
  // scan never picks up the UI's own state.
  const base = process.env.PRAXIS_WEB_HOME || path.join(os.homedir(), '.praxis', 'web');
  return base;
}

function registryPath() {
  return path.join(registryDir(), 'projects.json');
}

/**
 * Validates and pins a candidate project path.
 * @returns {{ok: true, root: string, name: string} | {ok: false, error: string}}
 */
export function resolveProject(candidate) {
  if (typeof candidate !== 'string' || candidate.trim() === '') {
    return { ok: false, error: 'path or Git URL must be a non-empty string' };
  }
  const trimmed = candidate.trim();

  // Accept remote Git URLs (https/http/ssh/git/shorthand) while strictly rejecting file:// or shell-unsafe strings
  if (/^file:/i.test(trimmed)) {
    return { ok: false, error: 'file:// URLs are not supported; supply a local directory path or https/ssh Git URL' };
  }
  if (!fs.existsSync(trimmed) && isGitUrl(trimmed)) {
    if (/[\s"'`$;&|<>]/.test(trimmed)) {
      return { ok: false, error: 'invalid characters in Git URL' };
    }
    const { displayUrl, repoName } = parseGitUrl(trimmed);
    return { ok: true, kind: 'git', root: displayUrl, name: repoName };
  }

  let resolved;
  try {
    resolved = fs.realpathSync(path.resolve(trimmed));
  } catch (err) {
    return { ok: false, error: `cannot resolve path: ${err.message}` };
  }
  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    return { ok: false, error: `cannot stat path: ${err.message}` };
  }
  if (!stat.isDirectory()) {
    return { ok: false, error: 'project path must be a directory' };
  }
  return { ok: true, kind: 'local', root: resolved, name: path.basename(resolved) || resolved };
}

/** Reads the registry; a missing or corrupt file yields an empty registry. */
export function readRegistry() {
  try {
    const data = JSON.parse(fs.readFileSync(registryPath(), 'utf8'));
    if (!data || !Array.isArray(data.projects)) return { projects: [] };
    return {
      projects: data.projects
        .filter(p => p && typeof p.id === 'string' && typeof p.root === 'string')
        .map(p => ({ ...p, outputDir: typeof p.outputDir === 'string' && p.outputDir ? p.outputDir : null })),
    };
  } catch {
    return { projects: [] };
  }
}

function writeRegistry(state) {
  fs.mkdirSync(registryDir(), { recursive: true });
  fs.writeFileSync(registryPath(), JSON.stringify(state, null, 2), 'utf8');
}

/** Lists registered projects, annotated with whether the pinned path still exists. */
export function listProjects() {
  return readRegistry().projects.map(p => {
    const kind = p.kind || (isGitUrl(p.root) ? 'git' : 'local');
    let present = kind === 'git';
    if (!present) {
      try {
        present = fs.statSync(p.root).isDirectory();
      } catch { present = false; }
    }
    let defaultReportsDir;
    try {
      defaultReportsDir = resolveScanDirs(p.root, null).reportsDir;
    } catch { defaultReportsDir = null; }
    return {
      id: p.id,
      name: p.name,
      kind,
      root: p.root,
      outputDir: p.outputDir || null,
      defaultReportsDir,
      present,
    };
  });
}

/**
 * Registers a project directory (with optional external report output directory).
 * Idempotent per resolved path; if already registered and `outputDir` is supplied, updates it.
 * @returns {{ok: true, project: object, created: boolean} | {ok: false, error: string}}
 */
export function addProject(candidate, outputDir = null) {
  const resolved = resolveProject(candidate);
  if (!resolved.ok) return { ok: false, error: resolved.error };

  const outCheck = validateResultsDir(outputDir);
  if (!outCheck.ok) return { ok: false, error: outCheck.error };

  const state = readRegistry();
  const existing = state.projects.find(p => p.root === resolved.root);
  if (existing) {
    if (outCheck.dir !== null && existing.outputDir !== outCheck.dir) {
      existing.outputDir = outCheck.dir;
      writeRegistry(state);
    }
    return { ok: true, project: existing, created: false };
  }
  if (state.projects.length >= MAX_PROJECTS) {
    return { ok: false, error: `registry is full (max ${MAX_PROJECTS} projects)` };
  }

  const project = {
    id: crypto.randomUUID(),
    name: resolved.name,
    kind: resolved.kind || 'local',
    root: resolved.root,
    outputDir: outCheck.dir,
    addedAt: new Date().toISOString(),
  };
  state.projects.push(project);
  writeRegistry(state);
  return { ok: true, project, created: true };
}

/** Updates a registered project's report output directory (null reverts to gitignored default). */
export function updateProjectOutputDir(id, outputDir = null) {
  if (typeof id !== 'string' || id === '') return { ok: false, error: 'project id required' };
  const outCheck = validateResultsDir(outputDir);
  if (!outCheck.ok) return { ok: false, error: outCheck.error };

  const state = readRegistry();
  const found = state.projects.find(p => p.id === id);
  if (!found) return { ok: false, error: 'unknown project id' };

  found.outputDir = outCheck.dir;
  writeRegistry(state);
  return { ok: true, project: found };
}

/** Removes a project by id. */
export function removeProject(id) {
  const state = readRegistry();
  const before = state.projects.length;
  state.projects = state.projects.filter(p => p.id !== id);
  if (state.projects.length === before) return { ok: false, error: 'no such project' };
  writeRegistry(state);
  return { ok: true };
}

/**
 * Looks up a project by id. This is the only way the API turns a client value into a
 * path — a client-supplied path is never resolved here.
 *
 * Returns `{ok:false}` for an unknown id, and flags a project whose pinned path has
 * since disappeared so the caller can report that honestly rather than failing opaquely.
 */
export function getProject(id) {
  if (typeof id !== 'string' || id === '') return { ok: false, error: 'project id required' };
  const found = readRegistry().projects.find(p => p.id === id);
  if (!found) return { ok: false, error: 'unknown project id' };
  const kind = found.kind || (isGitUrl(found.root) ? 'git' : 'local');
  let present = kind === 'git';
  if (!present) {
    try {
      present = fs.statSync(found.root).isDirectory();
    } catch { present = false; }
  }
  return { ok: true, project: { ...found, kind, present } };
}