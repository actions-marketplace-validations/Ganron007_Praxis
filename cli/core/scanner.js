/**
 * Shared File Discovery & Secret Scanner Core
 * ============================================
 *
 * Canonical implementation of `discoverProjectFiles` and `scanFileSecrets`
 * replacing duplicated `findFiles` and `scanFile` copies across CLI commands.
 */

import fs from 'fs';
import path from 'path';
import fg from './glob.js';
import {
  SECRET_PATTERNS,
  SKIP_DIRS,
  SKIP_EXTENSIONS,
  SKIP_FILENAMES,
  TEST_FILE_PATTERNS,
  MAX_FILE_SIZE,
  loadGitignorePatterns,
} from '../utils/patterns.js';
import { isHighEntropyMatch, isDocumentedSecretExample, getConfidence } from '../utils/entropy.js';
import { compileSafeProbeRegex } from '../utils/threatpack-loader.js';

function findUpwards(startDir, filename) {
  let dir = path.resolve(startDir);
  for (let i = 0; i < 8; i++) {
    const candidate = path.join(dir, filename);
    if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
  return null;
}

/**
 * Load `.praxisignore` patterns from `rootPath` (optionally walking upwards).
 */
export function loadPraxisIgnore(rootPath, { upwards = false } = {}) {
  const ignorePath = upwards
    ? findUpwards(rootPath, '.praxisignore')
    : path.join(rootPath, '.praxisignore');
  if (!ignorePath || !fs.existsSync(ignorePath)) return [];
  try {
    return fs.readFileSync(ignorePath, 'utf-8')
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('#'));
  } catch {
    return [];
  }
}

/**
 * Test whether `filePath` matches any `.praxisignore` pattern.
 */
export function isPraxisIgnored(filePath, rootPath, ignorePatterns) {
  if (!ignorePatterns || ignorePatterns.length === 0) return false;
  const relPath = path.relative(rootPath, filePath).replace(/\\/g, '/');

  return ignorePatterns.some(pattern => {
    if (pattern.endsWith('/')) {
      return relPath.startsWith(pattern) || relPath.includes(`/${pattern}`);
    }
    const escaped = pattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '[^/]*')
      .replace(/\?/g, '[^/]');
    return new RegExp(`(^|/)${escaped}($|/)`).test(relPath);
  });
}

/**
 * Discover scannable files under `rootPath`, honoring `.gitignore`, `.praxisignore`,
 * symlink refusal, `SKIP_DIRS`, `SKIP_EXTENSIONS`, `SKIP_FILENAMES`, size bounds,
 * and optional test/basename exclusions.
 */
export async function discoverProjectFiles(rootPath, options = {}) {
  const {
    includeTests = true,
    respectGitignore = true,
    respectPraxisignore = true,
    upwardsIgnore = false,
    ignorePatterns = null,
    excludeBasenames = [],
  } = options;

  const globIgnore = Array.from(SKIP_DIRS).map(dir => `**/${dir}/**`);
  if (respectGitignore) {
    globIgnore.push(...loadGitignorePatterns(rootPath));
  }

  const praxisPatterns = Array.isArray(ignorePatterns)
    ? ignorePatterns
    : (respectPraxisignore ? loadPraxisIgnore(rootPath, { upwards: upwardsIgnore }) : []);

  const excludeSet = excludeBasenames.length > 0 ? new Set(excludeBasenames) : null;

  const files = await fg('**/*', {
    cwd: rootPath,
    absolute: true,
    onlyFiles: true,
    ignore: globIgnore,
    dot: true,
  });

  const filtered = [];
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    if (SKIP_EXTENSIONS.has(ext)) continue;

    const basename = path.basename(file);
    if (SKIP_FILENAMES.has(basename)) continue;
    if (excludeSet && excludeSet.has(basename)) continue;
    if (basename.endsWith('.min.js') || basename.endsWith('.min.css')) continue;
    if (!includeTests && TEST_FILE_PATTERNS.some(p => p.test(file))) continue;
    if (praxisPatterns.length > 0 && isPraxisIgnored(file, rootPath, praxisPatterns)) continue;

    try {
      const lstats = fs.lstatSync(file);
      if (lstats.isSymbolicLink()) continue;
      if (fs.statSync(file).size > MAX_FILE_SIZE) continue;
    } catch {
      continue;
    }

    filtered.push(file);
  }

  filtered.sort();
  return filtered;
}

/**
 * Compile threat-intel extra secret rules (Gitleaks/GitGuardian feed) into
 * SECRET_PATTERNS-shaped entries. Remote-supplied regexes are a trust
 * boundary: they pass the ReDoS-safe compiler and hard caps on rule count
 * and pattern length, and anything unsafe/invalid is dropped silently.
 */
// Curated exclusions: feed rules that duplicate Praxis built-ins with worse
// precision. generic-api-key matches env-var *names* and documentation
// placeholders at scale; the built-in generic patterns already cover this
// class behind entropy + documented-example gating.
const EXCLUDED_INTEL_RULE_IDS = new Set(['generic-api-key']);

/** Literal runs (>=3 chars) outside character classes/escapes in a regex branch. */
function literalRunsOf(branch) {
  const withoutClasses = String(branch).replace(/\\./g, ' ').replace(/\[[^\]]*\]/g, ' ');
  return withoutClasses.match(/[A-Za-z0-9_-]{3,}/g) || [];
}

/** Split a regex source on top-level `|` (paren/bracket/escape aware). */
function splitTopLevelAlternation(src) {
  const parts = [];
  let depth = 0;
  let inClass = false;
  let cur = '';
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\\') { cur += ch + (src[i + 1] || ''); i++; continue; }
    if (inClass) {
      cur += ch;
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') { inClass = true; cur += ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if (ch === '|' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur);
  return parts;
}

/**
 * True when some top-level alternation branch has no literal anchor at all
 * (pure charset+quantifier, e.g. `[a-fA-F0-9]{40}`). Such branches match
 * git SHAs, hashes, and IDs everywhere — upstream Gitleaks stays safe only
 * via allowlists we do not carry, so the rule is dropped rather than fired.
 */
function hasUnanchoredBareEntropyBranch(regexStr) {
  // Strip a leading inline-flag group for branch analysis (compileSafeProbeRegex
  // handles flags separately at compile time).
  const body = String(regexStr).replace(/^\(\?[imsux]+\)/, '');
  const quantifiedClass = /\[[^\]]*\]\s*(?:\{\d+,\d*\}|\{\d+\}|\+|\*)/;
  const isBareEntropySegment = (seg) => literalRunsOf(seg).length === 0 && quantifiedClass.test(seg);
  // Whole top-level branch with no literal anchor…
  if (splitTopLevelAlternation(body).some(isBareEntropySegment)) return true;
  // …or any alternation segment at any depth (e.g. the bare `[a-fA-F0-9]{40}`
  // alternative nested inside a prefixed group — every git SHA matches it).
  return body.split('|').some(isBareEntropySegment);
}

export function compileExtraSecretPatterns(extraRules = [], { maxRules = 200, maxPatternLength = 500 } = {}) {
  const compiled = [];
  for (const r of (extraRules || []).slice(0, maxRules)) {
    if (!r?.regex || typeof r.regex !== 'string') continue;
    if (r.regex.length > maxPatternLength) continue;
    if (EXCLUDED_INTEL_RULE_IDS.has(String(r.id || '').toLowerCase())) continue;
    if (hasUnanchoredBareEntropyBranch(r.regex)) continue;
    try {
      const intelRule = `INTEL_${String(r.id || 'RULE').toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      compiled.push({
        rule: intelRule,
        title: intelRule.replace(/_/g, ' '),
        regex: compileSafeProbeRegex(r.regex),
        severity: r.severity || 'high',
        category: 'secrets',
        description: r.description || `Threat-intel secret rule (${r.source || 'feed'})`,
        requiresEntropyCheck: false,
      });
    } catch {
      // ReDoS-unsafe or invalid remote regex — dropped, never executed.
    }
  }
  return compiled;
}

/**
 * Scan a single file against secret / security patterns, honoring `praxis-ignore`,
 * documented example exemptions, and entropy filtering.
 */
export function scanFileSecrets(filePath, options = {}) {
  const {
    patterns = SECRET_PATTERNS,
    dedupBy = 'matched', // 'matched' | 'location' | 'none'
    file = null,
    defaultCategory = 'secret',
  } = options;

  const findings = [];
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const lines = content.split('\n');

    for (let lineNum = 0; lineNum < lines.length; lineNum++) {
      const line = lines[lineNum];
      if (/praxis-ignore/i.test(line)) continue;

      for (const pattern of patterns) {
        const re = pattern.regex;
        re.lastIndex = 0;

        let match;
        while ((match = re.exec(line)) !== null) {
          const zeroLength = match[0].length === 0;
          if (zeroLength) re.lastIndex = match.index + 1;
          if (isDocumentedSecretExample(pattern.rule, match[0])) continue;
          // Intel-feed patterns have no documented-example registry: apply the
          // same placeholder discipline directly (replace-with-your-key,
          // example/placeholder/xxxx/change-me are never live secrets).
          if (pattern.rule.startsWith('INTEL_') && /replace-with|your[-_](?:api[-_]?key|key|token|secret)|example|placeholder|xxxx|change-me|insert[-_]your/i.test(match[0])) continue;
          if (pattern.requiresEntropyCheck && !isHighEntropyMatch(match[0])) continue;

          findings.push({
            ...(file ? { file } : {}),
            line: lineNum + 1,
            column: match.index + 1,
            matched: match[0],
            patternName: pattern.rule,
            rule: pattern.rule,
            title: pattern.title,
            type: pattern.rule,
            severity: pattern.severity,
            confidence: getConfidence(pattern, match[0]),
            evidenceTier: 'proven',
            description: pattern.description,
            category: pattern.category || defaultCategory,
            fix: 'Move to environment variable. Never commit to source control.',
          });

          if (!re.global) break;
          if (!zeroLength && match.index === re.lastIndex) re.lastIndex++;
        }
      }
    }
  } catch {
    // Skip unreadable files
  }

  if (dedupBy === 'none') return findings;

  const seen = new Set();
  return findings.filter(f => {
    const key = dedupBy === 'location'
      ? `${f.line}:${f.severity}:${f.category}`
      : `${f.line}:${f.matched}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
