/**
 * Remote Git Repository Scanner Helper
 * =====================================
 *
 * Enables direct scanning of remote Git repositories (GitHub, GitLab, Bitbucket,
 * Azure DevOps, self-hosted Git, SSH repos).
 *
 * Features:
 *   - Automatic Git URL recognition (HTTPS, HTTP, SSH, git://, shorthand)
 *   - Shallow cloning (--depth 1 by default for fast SAST scans)
 *   - Branch/tag selection (--branch / -b)
 *   - Private repository auth (token injection via PRAXIS_GIT_TOKEN, GITHUB_TOKEN, or --git-token)
 *   - Complete token redaction: raw tokens never leak into console, logs, or reports
 *   - Git commit history secret scanning (--git-history)
 *   - Secure temporary workspace creation and guaranteed cleanup (try/finally)
 */

import { execFileSafe } from './safe-exec.js';
import fs from 'fs';
import path from 'path';
import os from 'os';

// Regex matching remote Git URLs
const GIT_URL_PATTERN = /^(?:git@[a-zA-Z0-9_.-]+:|https?:\/\/|git:\/\/|ssh:\/\/|gh:|github:|gitlab:)[^\s]+$/i;

/**
 * Check if a target string is a remote Git URL.
 *
 * @param {string} target
 * @returns {boolean}
 */
export function isGitUrl(target = '') {
  if (!target || typeof target !== 'string') return false;
  const trimmed = target.trim();

  // If it's an existing file or directory on local disk, it's local
  if (fs.existsSync(trimmed)) return false;

  if (GIT_URL_PATTERN.test(trimmed)) return true;

  // Recognise host.com/owner/repo or host.com/owner/repo.git
  if (/^(?:github\.com|gitlab\.com|bitbucket\.org)\/[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+(?:\.git)?$/i.test(trimmed)) {
    return true;
  }

  return false;
}

/**
 * Redact sensitive authentication credentials from a Git URL.
 *
 * @param {string} url
 * @returns {string}
 */
export function redactGitUrl(url = '') {
  if (!url || typeof url !== 'string') return '';
  let raw = url.replace(/((?:https?|ssh|git):\/\/)([^:@\s]+)(?::([^@\s]+))?@/gi, '$1***@');
  try {
    const parsed = new URL(raw);
    if (parsed.search) parsed.search = '?***';
    if (parsed.hash) parsed.hash = '#***';
    raw = parsed.toString();
  } catch {
    raw = raw.replace(/[?#].*$/, '?***');
  }
  return raw;
}

/**
 * Parse a Git URL into its constituent parts and normalize it for cloning.
 *
 * @param {string} target
 * @param {object} options
 * @returns {{ cloneUrl: string, displayUrl: string, repoName: string, provider: string }}
 */
export function parseGitUrl(target = '', options = {}) {
  let raw = target.trim();

  // Shorthand expansions
  if (raw.startsWith('gh:') || raw.startsWith('github:')) {
    const slug = raw.replace(/^(?:gh|github):/, '');
    raw = `https://github.com/${slug}`;
  } else if (raw.startsWith('gitlab:')) {
    const slug = raw.replace(/^gitlab:/, '');
    raw = `https://gitlab.com/${slug}`;
  } else if (/^(?:github\.com|gitlab\.com|bitbucket\.org)\//i.test(raw)) {
    raw = `https://${raw}`;
  }

  let hostname = raw.match(/^git@([^:]+):/)?.[1]?.toLowerCase() || '';
  try { hostname = new URL(raw).hostname.toLowerCase(); } catch { /* local clone path or SCP syntax */ }
  const provider = {
    'github.com': 'github', 'gitlab.com': 'gitlab', 'bitbucket.org': 'bitbucket', 'dev.azure.com': 'azure',
  }[hostname] || 'git';

  // Extract clean repository name
  let repoName = 'repository';
  const nameMatch = raw.match(/\/([a-zA-Z0-9_.-]+?)(?:\.git)?(?:\/)?$/);
  if (nameMatch && nameMatch[1] && nameMatch[1] !== '.' && nameMatch[1] !== '..') {
    repoName = nameMatch[1];
  }

  const displayUrl = redactGitUrl(raw);

  // Auth token injection for private repositories (if requested)
  // A GitHub credential must never be forwarded to another Git host or a lookalike.
  const token = options.gitToken || process.env.PRAXIS_GIT_TOKEN || process.env.GIT_TOKEN ||
    (hostname === 'github.com' ? process.env.GITHUB_TOKEN : undefined);
  let cloneUrl = raw;

  if (token && raw.startsWith('https://')) {
    const urlObj = new URL(raw);
    urlObj.username = 'x-access-token';
    urlObj.password = token;
    cloneUrl = urlObj.toString();
  }

  return { cloneUrl, displayUrl, repoName, provider, authToken: token || null };
}

/**
 * Verify git CLI availability.
 *
 * @returns {boolean}
 */
export function checkGitInstalled() {
  try {
    execFileSafe('git', ['--version'], { stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}

function stripUrlCredentials(raw) {
  try {
    const url = new URL(raw);
    url.username = '';
    url.password = '';
    return url.toString();
  } catch {
    return raw.replace(/((?:https?|ssh|git):\/\/)([^:@\s]+)(?::([^@\s]+))?@/gi, '$1');
  }
}

function createAskpass(token, username, verbose) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-askpass-'));
  try { fs.chmodSync(dir, 0o700); } catch { /* best effort on Windows */ }
  const script = path.join(dir, 'askpass.js');
  fs.writeFileSync(script, `#!/usr/bin/env node\nconst prompt = process.argv[2] || '';\nif (/username/i.test(prompt)) process.stdout.write(${JSON.stringify(username || 'x-access-token')} + '\\n');\nelse process.stdout.write((process.env.PRAXIS_GIT_TOKEN || '') + '\\n');\n`, { mode: 0o700 });
  let launcher;
  if (process.platform === 'win32') {
    launcher = path.join(dir, 'askpass.cmd');
    fs.writeFileSync(launcher, `@"${process.execPath}" "${script}" %*\r\n`, 'utf8');
  } else {
    launcher = path.join(dir, 'askpass.sh');
    fs.writeFileSync(launcher, `#!/bin/sh\nexec "${process.execPath}" "${script}" "$@"\n`, { mode: 0o700 });
    try { fs.chmodSync(launcher, 0o700); } catch { /* best effort */ }
  }
  return {
    path: launcher,
    cleanup: () => {
      try { fs.rmSync(dir, { recursive: true, force: true }); }
      catch (err) { if (verbose) console.warn(`Praxis: failed to remove temporary Git askpass helper: ${err.message}`); }
    },
  };
}

/**
 * Clone a remote Git repository into a secure temporary directory.
 *
 * @param {string} gitTarget - Remote repository URL or shorthand
 * @param {object} options
 * @param {string} [options.branch] - Specific branch or tag
 * @param {number} [options.depth=1] - Shallow clone depth (0 for full history)
 * @param {string} [options.gitToken] - Auth token
 * @param {boolean} [options.submodules=false] - Clone submodules
 * @param {number} [options.timeout=120000] - Clone timeout in ms
 * @returns {{ tempDir: string, repoName: string, displayUrl: string, branch?: string, cleanup: () => void }}
 */
export function cloneGitRepo(gitTarget, options = {}) {
  if (!checkGitInstalled()) {
    throw new Error('git CLI is required to scan remote repositories. Please install git and ensure it is on PATH.');
  }

  const { cloneUrl, displayUrl, repoName, authToken } = parseGitUrl(gitTarget, options);
  const safeCloneUrl = stripUrlCredentials(cloneUrl);
  if (safeCloneUrl.startsWith('-')) {
    throw new Error('Invalid Git target URL');
  }
  if (options.branch !== undefined && options.branch !== null && options.branch !== '') {
    const branch = String(options.branch);
    if (branch.startsWith('-') || /[\s\0]/.test(branch)) {
      throw new Error('Invalid Git branch name');
    }
  }

  // mkdtemp creates a private 0700 directory on POSIX; never place private
  // clone contents in a predictable world-traversable directory.
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `praxis-repo-${repoName}-`));
  try { fs.chmodSync(tempDir, 0o700); } catch { /* best effort on Windows */ }
  let askpass = null;
  let credential = authToken;
  let credentialUser = 'x-access-token';
  try {
    const parsed = new URL(cloneUrl);
    if (parsed.password) credential = credential || decodeURIComponent(parsed.password);
    if (parsed.username) credentialUser = decodeURIComponent(parsed.username);
  } catch { /* SCP-style/local path */ }
  if (credential) askpass = createAskpass(credential, credentialUser, Boolean(options.verbose));

  const parsedDepth = options.depth !== undefined ? Number.parseInt(options.depth, 10) : (options.gitHistory ? 50 : 1);
  const depth = Number.isFinite(parsedDepth) && parsedDepth >= 0 ? parsedDepth : 1;
  const args = ['clone'];

  if (depth > 0 && !options.fullHistory) {
    args.push('--depth', String(depth));
  }

  if (options.branch) {
    args.push('--branch', String(options.branch), '--single-branch');
  }

  if (options.submodules) {
    args.push('--recurse-submodules');
  }

  args.push('--', safeCloneUrl, tempDir);

  const cleanup = () => {
    try {
      if (fs.existsSync(tempDir)) {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    } catch (err) {
      if (options.verbose) console.warn(`Praxis: failed to remove temporary clone ${tempDir}: ${err.message}`);
    } finally {
      askpass?.cleanup();
    }
  };

  try {
    const remote = /^(?:https?|ssh|git):\/\/|^git@/i.test(safeCloneUrl);
    execFileSafe('git', args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: options.timeout || 120000,
      allowFileProtocol: !remote,
      env: {
        ...process.env,
        GIT_TERMINAL_PROMPT: '0', // Do not hang on interactive credentials
        ...(askpass ? { GIT_ASKPASS: askpass.path, PRAXIS_GIT_TOKEN: credential } : {}),
      },
    });

    return {
      tempDir,
      repoName,
      displayUrl,
      branch: options.branch,
      cleanup,
    };
  } catch (err) {
    cleanup();
    // Redact any tokens from error output before rethrowing
    const rawMsg = err.stderr ? err.stderr.toString('utf8') : err.message;
    const sanitizedMsg = redactGitUrl(rawMsg).split(credential || '\0').join('***');
    throw new Error(`Failed to clone git repository (${displayUrl}): ${sanitizedMsg}`, { cause: err });
  }
}
