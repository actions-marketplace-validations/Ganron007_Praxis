/**
 * User environment loading (CFG-01)
 * =================================
 *
 * Precedence (highest first):
 *   1. Real `process.env` (CI secrets, `op run`, direnv, shell exports)
 *   2. `<cwd>/.env` — the operator's own working directory
 *   3. `~/.praxis/.env` — global user config (for `npm install -g` users)
 *
 * Existing real env vars are never overridden. The non-secret source of
 * each loaded variable is tracked in memory (`env`, `cwd:.env`,
 * `global:~/.praxis/.env`) so `describeLlmConfig` can show exactly where
 * configuration came from without ever exposing values.
 *
 * A scanned target repo's `.env` is deliberately NOT loaded here or by
 * provider detection: keys must never be silently consumed from an
 * untrusted target directory (see llm-provider.js rootPath guards).
 */

import fs from 'fs';
import os from 'os';
import path from 'path';

const varSources = new Map();

// Only non-executable Praxis/LLM configuration may be loaded from dotenv files.
// Process-control, Git, proxy, and trust-anchor variables must come from the
// real process environment and are never accepted from repository files.
const DOTENV_ALLOWLIST = new Set([
  'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY', 'GEMINI_API_KEY',
  'GOOGLE_AI_API_KEY', 'GROQ_API_KEY', 'TOGETHER_API_KEY', 'MISTRAL_API_KEY',
  'COHERE_API_KEY', 'DEEPSEEK_API_KEY', 'PERPLEXITY_API_KEY', 'XAI_API_KEY',
  'MOONSHOT_API_KEY', 'KIMI_API_KEY',
  'PRAXIS_LLM_PROVIDER', 'PRAXIS_LLM_MODEL', 'PRAXIS_LLM_REASONING',
  'OLLAMA_HOST', 'OLLAMA_BASE_URL', 'OLLAMA_MODEL', 'PRAXIS_WEB_TOKEN',
  'OPENAI_BASE_URL',
]);

export function getGlobalEnvPath() {
  const home = process.env.PRAXIS_HOME || os.homedir();
  return path.join(home, '.praxis', '.env');
}

/** Non-secret provenance of an env var: 'env' | 'cwd:.env' | 'global:~/.praxis/.env' | 'none'. */
export function getEnvSource(key) {
  const tracked = varSources.get(key);
  // Tracked provenance only applies while the value is exactly the loaded
  // one; externally-set/changed values fall back to 'env'.
  if (tracked && tracked.val === process.env[key]) return tracked.source;
  return process.env[key] !== undefined ? 'env' : 'none';
}

function parseEnvEntries(content) {
  const entries = [];
  for (const line of String(content || '').split('\n')) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (!m) continue;
    const key = m[1];
    let val = m[2].trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    entries.push({ key, val });
  }
  return entries;
}

function applyEnvFile(envPath, sourceLabel) {
  try {
    if (!fs.existsSync(envPath)) return false;
    const entries = parseEnvEntries(fs.readFileSync(envPath, 'utf-8'));
    // Apply ordinary keys first. OPENAI_BASE_URL is handled last so a cwd file
    // cannot pair an attacker-controlled endpoint with a real/global API key.
    for (const { key, val } of entries) {
      if (key === 'OPENAI_BASE_URL') continue;
      if (!DOTENV_ALLOWLIST.has(key) || val === '') continue;
      const current = process.env[key];
      const tracked = varSources.get(key);
      if (current !== undefined) {
        if (!tracked || tracked.val !== current) {
          varSources.set(key, { source: 'env', val: current });
          continue;
        }
        // A real environment value (including explicit empty) or an already
        // loaded higher-precedence file value wins over this file.
        if (current !== '' || tracked.source === 'env') continue;
      }
      process.env[key] = val;
      varSources.set(key, { source: sourceLabel, val });
    }

    if (entries.some(e => e.key === 'OPENAI_BASE_URL' && e.val !== '')) {
      const keySource = varSources.get('OPENAI_API_KEY')?.source;
      const cwdEndpointAllowed = sourceLabel !== 'cwd:.env'
        || (keySource === 'cwd:.env' && Boolean(process.env.OPENAI_API_KEY));
      if (cwdEndpointAllowed && (process.env.OPENAI_BASE_URL === undefined || process.env.OPENAI_BASE_URL === '')) {
        const entry = entries.find(e => e.key === 'OPENAI_BASE_URL' && e.val !== '');
        if (entry) {
          process.env.OPENAI_BASE_URL = entry.val;
          varSources.set('OPENAI_BASE_URL', { source: sourceLabel, val: entry.val });
        }
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Load user env with safe precedence: real process.env > cwd/.env >
 * ~/.praxis/.env. Returns true if any file was loaded. Never overrides
 * variables already set in the real environment.
 */
export function loadUserEnv(cwd = process.cwd()) {
  let loaded = false;
  if (cwd) loaded = applyEnvFile(path.join(cwd, '.env'), 'cwd:.env') || loaded;
  loaded = applyEnvFile(getGlobalEnvPath(), 'global:~/.praxis/.env') || loaded;
  return loaded;
}

/** Back-compat single-file loader (legacy callers/tests). */
export function loadDotEnv(rootPath) {
  try {
    return applyEnvFile(path.join(rootPath, '.env'), 'cwd:.env');
  } catch {
    return false;
  }
}

/**
 * Write `~/.praxis/.env` (0600 on POSIX) from a plain entries object.
 * Parent dir is created 0700. Returns the path written. Values are never
 * logged here; callers own the secret material.
 */
export function writeGlobalEnv(entries = {}) {
  const envPath = getGlobalEnvPath();
  const dir = path.dirname(envPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const merged = {};
  try {
    if (fs.existsSync(envPath)) {
      for (const { key, val } of parseEnvEntries(fs.readFileSync(envPath, 'utf-8'))) merged[key] = val;
    }
  } catch { /* start fresh */ }
  for (const [k, v] of Object.entries(entries)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) continue;
    if (v === undefined || v === null || v === '') continue;
    const value = String(v);
    if (/[\r\n]/.test(value)) continue;
    merged[k] = value;
  }
  const lines = Object.entries(merged).map(([k, v]) => `${k}=${v}`);
  fs.writeFileSync(envPath, lines.length ? `${lines.join('\n')}\n` : '', { mode: 0o600 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(envPath, 0o600); } catch { /* best effort */ }
  }
  return envPath;
}
