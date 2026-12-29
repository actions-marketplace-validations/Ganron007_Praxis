/**
 * Trusted absolute-path resolution for external programs.
 *
 * Programs are never resolved from the scanned project's current directory
 * (Windows executable planting), and Git must not honour repository
 * fsmonitor/hooks configuration while Praxis inspects an untrusted checkout.
 */

import fs from 'fs';
import path from 'path';
import { execFileSync, execFile, spawn, spawnSync } from 'child_process';

const executableCache = new Map();
const isWindows = process.platform === 'win32';

function trustedFile(candidate) {
  try {
    const stat = fs.statSync(candidate);
    if (!stat.isFile()) return null;
    if (!isWindows) fs.accessSync(candidate, fs.constants.X_OK);
    return fs.realpathSync(candidate);
  } catch {
    return null;
  }
}

function pathDirectories(env, cwd) {
  const raw = String(env.PATH || env.Path || '');
  const excluded = new Set([
    path.resolve(process.cwd()).toLowerCase(),
    path.resolve(cwd || process.cwd()).toLowerCase(),
  ]);
  const dirs = [];
  for (const segment of raw.split(path.delimiter)) {
    const value = segment.trim().replace(/^"|"$/g, '');
    if (!value || value === '.') continue;
    // Relative PATH entries are ambiguous once a command runs with an
    // untrusted cwd; only explicit absolute directories are trusted.
    if (!path.isAbsolute(value)) continue;
    const resolved = path.resolve(value);
    if (excluded.has(resolved.toLowerCase())) continue;
    dirs.push(resolved);
  }
  return dirs;
}

/**
 * Resolve a command only from explicit absolute PATH directories, never from
 * empty segments, `.`, the operator cwd, or the scanned target cwd.
 */
export function resolveTrustedExecutable(command, { cwd = process.cwd(), env = process.env } = {}) {
  if (typeof command !== 'string' || !command || command.includes('\0')) {
    throw new Error('invalid executable command');
  }
  if (path.isAbsolute(command)) {
    const file = trustedFile(command);
    if (!file) throw new Error(`executable not found: ${command}`);
    return file;
  }
  if (/[\\/]/.test(command)) throw new Error(`executable must be a bare command name: ${command}`);

  const cacheKey = `${command}|${env.PATH || env.Path || ''}|${path.resolve(cwd)}`;
  if (executableCache.has(cacheKey)) return executableCache.get(cacheKey);

  const exts = isWindows
    ? (path.extname(command)
      ? ['']
      : String(env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean))
    : [''];
  for (const dir of pathDirectories(env, cwd)) {
    for (const ext of exts) {
      const file = trustedFile(path.join(dir, command + ext));
      if (file) {
        executableCache.set(cacheKey, file);
        return file;
      }
    }
  }
  throw new Error(`executable not found in trusted PATH: ${command}`);
}

function nodeCliScript(name) {
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, 'node_modules', 'npm', 'bin', name),
    path.join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', name),
  ];
  return candidates.find(candidate => fs.existsSync(candidate)) || null;
}

/** Resolve npm (and npx) to Node + npm's CLI script, avoiding .cmd shell shims. */
export function resolveNpmCommand(args = [], options = {}) {
  const override = options.env?.PRAXIS_NPM_CLI_PATH || process.env.PRAXIS_NPM_CLI_PATH;
  if (override) {
    const resolved = path.resolve(override);
    const file = (() => {
      try {
        return fs.statSync(resolved).isFile() ? fs.realpathSync(resolved) : null;
      } catch {
        return null;
      }
    })();
    if (!file) throw new Error(`invalid PRAXIS_NPM_CLI_PATH: ${override}`);
    return { command: process.execPath, args: [file, ...args] };
  }
  const script = nodeCliScript('npm-cli.js');
  if (script) return { command: process.execPath, args: [script, ...args] };
  return { command: resolveTrustedExecutable('npm', options), args };
}

function quoteWindowsArg(value) {
  const text = String(value ?? '');
  return `"${text.replace(/"/g, '\\"')}"`;
}

/** Resolve a runtime command, including safe Windows .cmd/.bat handling. */
export function resolveRuntimeCommand(command, args = [], options = {}) {
  const env = options.env || process.env;
  const finalArgs = command === 'git' && !options.skipGitHardening
    ? safeGitArgs(args, { allowFileProtocol: Boolean(options.allowFileProtocol) })
    : args;
  if (['npm', 'npm.cmd'].includes(String(command).toLowerCase())) {
    return resolveNpmCommand(finalArgs, options);
  }
  if (['npx', 'npx.cmd'].includes(String(command).toLowerCase())) {
    const script = nodeCliScript('npx-cli.js');
    if (script) return { command: process.execPath, args: [script, ...finalArgs] };
  }
  const resolved = resolveTrustedExecutable(command, options);
  if (isWindows && /\.(cmd|bat)$/i.test(resolved)) {
    const comspec = resolveTrustedExecutable(env.ComSpec || 'cmd.exe', options);
    const line = `"${[resolved, ...finalArgs].map(quoteWindowsArg).join(' ')}"`;
    return { command: comspec, args: ['/d', '/s', '/c', line], windowsVerbatimArguments: true };
  }
  return { command: resolved, args: finalArgs };
}

/** Git flags which disable repository-controlled fsmonitor and hooks. */
export function safeGitArgs(args = [], { allowFileProtocol = false } = {}) {
  return [
    '-c', 'core.fsmonitor=false',
    '-c', 'core.hooksPath=',
    ...(allowFileProtocol ? [] : ['-c', 'protocol.file.allow=never']),
    ...args,
  ];
}

export function execFileSafe(command, args = [], options = {}) {
  const resolved = resolveRuntimeCommand(command, args, options);
  return execFileSync(resolved.command, resolved.args, {
    ...options,
    shell: false,
    windowsVerbatimArguments: resolved.windowsVerbatimArguments ?? false,
  });
}

export function spawnSafe(command, args = [], options = {}) {
  const resolved = resolveRuntimeCommand(command, args, options);
  return spawn(resolved.command, resolved.args, {
    ...options,
    shell: false,
    windowsVerbatimArguments: resolved.windowsVerbatimArguments ?? false,
  });
}

export function execFileAsync(command, args = [], options = {}) {
  const resolved = resolveRuntimeCommand(command, args, options);
  return new Promise((resolve, reject) => {
    execFile(resolved.command, resolved.args, {
      ...options,
      shell: false,
      windowsVerbatimArguments: resolved.windowsVerbatimArguments ?? false,
    }, (err, stdout, stderr) => {
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      } else {
        resolve({ stdout, stderr });
      }
    });
  });
}

export function spawnSyncSafe(command, args = [], options = {}) {
  const resolved = resolveRuntimeCommand(command, args, options);
  return spawnSync(resolved.command, resolved.args, {
    ...options,
    shell: false,
    windowsVerbatimArguments: resolved.windowsVerbatimArguments ?? false,
  });
}

export function _clearExecutableCache() {
  executableCache.clear();
}
