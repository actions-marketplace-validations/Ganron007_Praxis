/**
 * BaseAgent — Foundation for all security scanning agents
 * ========================================================
 *
 * Every agent in praxis extends BaseAgent. It provides:
 *   - Standard finding format
 *   - File discovery with skip-list support
 *   - Severity classification
 *   - Consistent output interface
 *
 * USAGE:
 *   class MyAgent extends BaseAgent {
 *     constructor() { super('MyAgent', 'Description', 'category'); }
 *     async analyze(context) { return [findings]; }
 *   }
 */

import fs from 'fs';
import path from 'path';
import fg from '../core/glob.js';
import { SKIP_DIRS, SKIP_EXTENSIONS, SKIP_FILENAMES, TEST_FILE_PATTERNS, MAX_FILE_SIZE, MAX_SCAN_FILES, loadGitignorePatterns } from '../utils/patterns.js';
import { isPraxisIgnored } from '../core/scanner.js';

// =============================================================================
// RULE-TABLE SUPPRESSION
// =============================================================================
//
// A detection rule table is data, not code, and it necessarily contains the
// signatures it hunts for: a rule's `description:` spells out the insecure call
// it is looking for, so that prose matches the rule itself. Scanning our own
// tables therefore reported every rule describing itself — 138 of 271 findings
// in a self-scan, over half the report.
//
// Keep this comment free of concrete API names: quoting one makes this file a
// match for the very rule being discussed.
//
// Suppression is deliberately two-stage so it cannot mask a real finding:
//   1. the FILE must be a rule table (two or more matcher entries against rule
//      ids — something application code never declares), and
//   2. the LINE must be a rule field holding prose or a pattern.
// A file that merely uses the words "description" or "fix" fails stage 1 and is
// scanned normally.

const RULE_MATCHER_FIELD = /^\s*(?:regex|pattern|detectionRegex)\s*:/;
const RULE_ID_FIELD = /^\s*(?:rule|id|name)\s*:\s*['"`]/;
const RULE_PROSE_FIELD =
  /^\s*(?:title|description|fix|note|recommendation|regex|pattern|detectionRegex|severity|cwe|owasp|confidence|id|rule)\s*:/;

const MIN_RULE_TABLE_ENTRIES = 2;

/**
 * Build the set of line indexes that hold rule-table prose rather than code.
 *
 * Returns `null` when the file is not a rule table, so callers get "scan this
 * file normally" for free. Reuse the returned Set for the whole file: building
 * it is one cheap pass, and callers that scan line by line would otherwise
 * repeat it per line.
 *
 * @param {string[]} lines
 * @returns {Set<number>|null} zero-based indexes of rule-definition lines
 */
export function ruleTableLineMask(lines) {
  let matchers = 0;
  let ids = 0;
  for (const line of lines) {
    if (RULE_MATCHER_FIELD.test(line)) matchers++;
    else if (RULE_ID_FIELD.test(line)) ids++;
  }
  if (matchers < MIN_RULE_TABLE_ENTRIES || ids < MIN_RULE_TABLE_ENTRIES) return null;

  const mask = new Set();
  for (let i = 0; i < lines.length; i++) {
    if (RULE_PROSE_FIELD.test(lines[i])) mask.add(i);
  }
  return mask;
}

// =============================================================================
// CANONICAL SCHEMA (CODE-06 / DES-05)
// =============================================================================

/** Canonical severity values for rules and findings. */
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * Canonical evidence tiers (ENG-03): how the finding was established.
 * `proven` — binary/opcode parsing, AST/dataflow taint, structural
 * manifest/IaC checks, verified secrets/CVEs, VerifierAgent-confirmed.
 * `heuristic` — regex/window pattern match without confirmation (the
 * default for scanFileWithPatterns).
 * `advisory` — LLM review/swarm judgement and repo-level governance
 * absence findings.
 */
export const EVIDENCE_TIERS = ['proven', 'heuristic', 'advisory'];

/**
 * Deduplicate findings at merge points (DES-06): same file + line + CWE
 * (falling back to rule id when no CWE) collapses to one finding — the
 * highest severity, then highest confidence, then first seen. This stops
 * agent-vs-scanner and agent-vs-LLM-review duplicates of the same issue
 * under different rule IDs from inflating scores and counts.
 */
export function deduplicateFindings(findings) {
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const CONF_RANK = { high: 2, medium: 1, low: 0 };
  const TIER_RANK = { proven: 2, heuristic: 1, advisory: 0 };
  const byKey = new Map();
  for (const f of findings) {
    const family = f.cwe ? String(f.cwe).toUpperCase() : f.rule;
    const key = `${f.file}:${f.line}:${family}`;
    const prev = byKey.get(key);
    if (!prev) { byKey.set(key, f); continue; }
    const sev = SEV_RANK[f.severity] ?? 2;
    const prevSev = SEV_RANK[prev.severity] ?? 2;
    const better = sev > prevSev
      || (sev === prevSev && (CONF_RANK[f.confidence] ?? 1) > (CONF_RANK[prev.confidence] ?? 1))
      || (sev === prevSev && (CONF_RANK[f.confidence] ?? 1) === (CONF_RANK[prev.confidence] ?? 1)
        && (TIER_RANK[f.evidenceTier] ?? 1) > (TIER_RANK[prev.evidenceTier] ?? 1));
    if (better) byKey.set(key, f);
  }
  return [...byKey.values()];
}

/** Canonical scoring categories (DES-05) — the 8 `ScoringEngine` buckets. */
export const CANONICAL_CATEGORIES = ['secrets', 'injection', 'deps', 'auth', 'config', 'supply-chain', 'api', 'llm'];

/**
 * Legal non-canonical finding categories and their scoring resolution.
 * `null` means "recognized but unscored" (recon metadata). Anything outside
 * CANONICAL_CATEGORIES ∪ these keys is rejected by createFinding /
 * ScoringEngine.resolveCategory instead of silently misrouting.
 */
export const CATEGORY_ALIASES = {
  'secret': 'secrets',
  'vulnerability': 'injection',
  'ssrf': 'injection',        // OWASP 2025: SSRF merged into A01 Broken Access Control
  'history': 'secrets',
  'cicd': 'config',
  'mobile': 'injection',
  'privacy': 'config',
  'mcp': 'llm',
  'agentic': 'llm',
  'rag': 'llm',
  'vibe': 'injection',        // Vibe coding findings → Code Vulnerabilities
  'exception': 'injection',   // OWASP A10:2025 — Mishandling of Exceptional Conditions
  'agent-config': 'llm',      // Agent config security → AI/LLM category
  'agentic-security': 'llm',  // Agent telemetry/behavior security → AI/LLM category
  'memory-poisoning': 'llm',  // Memory poisoning → AI/LLM category
  'legal': 'config',          // Legal/IP risk → configuration/compliance bucket (was silent injection default)
  'recon': null,              // skip recon findings
};

/** Every category string a finding may legally carry. */
export const LEGAL_FINDING_CATEGORIES = [...CANONICAL_CATEGORIES, ...Object.keys(CATEGORY_ALIASES)];

/** Canonical standards-tag shapes for `finding.owasp` / rule `owasp`. */
export const OWASP_TAG_RE = /^(A\d{2}(:\d{4})?|LLM\d{2}(:\d{4})?|ASI-?\d{2}|M\d{1,2}|CICD-SEC-\d+)$/;

/** Canonicalize a standards tag (`ASI-01` → `ASI01`); null passes through. */
export function normalizeOwaspTag(value) {
  if (value === null || value === undefined) return null;
  return String(value).trim().replace(/^ASI-(\d)/i, 'ASI$1');
}

/**
 * Validate one canonical rule record:
 * { rule: string, title: string, regex: RegExp, severity?, ... }.
 * Throws TypeError on any legacy variant (`pattern` field, string regex,
 * missing rule/title) so schema drift fails loudly in tests instead of
 * silently dropping a rule family at runtime.
 */
export function validateRuleRecord(entry, where = 'rule table') {
  const label = entry?.rule || entry?.title || '(unnamed)';
  if (!entry || typeof entry !== 'object') {
    throw new TypeError(`Non-canonical rule record in ${where}: expected object, got ${typeof entry}`);
  }
  if (typeof entry.rule !== 'string' || entry.rule.trim() === '') {
    throw new TypeError(`Non-canonical rule record in ${where}: "rule" must be a non-empty string (got ${JSON.stringify(entry.rule)})`);
  }
  if (typeof entry.title !== 'string' || entry.title.trim() === '') {
    throw new TypeError(`Non-canonical rule record ${label} in ${where}: "title" must be a non-empty string`);
  }
  if (!(entry.regex instanceof RegExp)) {
    throw new TypeError(`Non-canonical rule record ${label} in ${where}: "regex" must be a RegExp instance (legacy "pattern" field or string regex?)`);
  }
  if (entry.severity !== undefined && !SEVERITIES.includes(entry.severity)) {
    throw new TypeError(`Non-canonical rule record ${label} in ${where}: invalid severity ${JSON.stringify(entry.severity)} (expected one of ${SEVERITIES.join('|')})`);
  }
  if (entry.owasp !== undefined && entry.owasp !== null && !OWASP_TAG_RE.test(String(entry.owasp))) {
    throw new TypeError(`Non-canonical rule record ${label} in ${where}: invalid owasp tag ${JSON.stringify(entry.owasp)}`);
  }
  if (entry.cwe !== undefined && entry.cwe !== null && !/^CWE-\d+$/i.test(String(entry.cwe))) {
    throw new TypeError(`Non-canonical rule record ${label} in ${where}: invalid cwe ${JSON.stringify(entry.cwe)} (expected CWE-<number>)`);
  }
  return entry;
}

// =============================================================================
// FINDING FACTORY
// =============================================================================

/**
 * Size-capped file read for callers that are not BaseAgent subclasses
 * (DES-08): returns null on unreadable or >MAX_FILE_SIZE files.
 */
export function readFileCapped(filePath) {
  try {
    if (fs.statSync(filePath).size > MAX_FILE_SIZE) return null;
    return fs.readFileSync(filePath, 'utf-8');
  } catch {
    return null;
  }
}

/** JSON variant of readFileCapped: parsed value, or null on any failure. */
export function readJsonCapped(filePath) {
  const raw = readFileCapped(filePath);
  if (raw === null) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

/**
 * Create a standardized finding object.
 */
export function createFinding({
  file,
  line = 0,
  column = 0,
  severity = 'medium',
  category = 'vulnerability',
  rule,
  title,
  description,
  matched = '',
  confidence = 'high',
  cwe = null,
  owasp = null,
  eaa = null,
  fix = null,
  evidenceTier = 'heuristic',
}) {
  if (!SEVERITIES.includes(severity)) {
    throw new TypeError(`createFinding: invalid severity ${JSON.stringify(severity)} (expected one of ${SEVERITIES.join('|')})`);
  }
  if (!EVIDENCE_TIERS.includes(evidenceTier)) {
    throw new TypeError(`createFinding (${rule}): invalid evidenceTier ${JSON.stringify(evidenceTier)} (expected one of ${EVIDENCE_TIERS.join('|')})`);
  }
  if (typeof rule !== 'string' || rule.trim() === '') {
    throw new TypeError('createFinding: "rule" must be a non-empty string');
  }
  if (typeof title !== 'string' || title.trim() === '') {
    throw new TypeError(`createFinding (${rule}): "title" must be a non-empty string`);
  }
  if (typeof matched !== 'string') {
    throw new TypeError(`createFinding (${rule}): "matched" must be a string (use matched:, not snippet:)`);
  }
  if (!LEGAL_FINDING_CATEGORIES.includes(category)) {
    throw new TypeError(`createFinding (${rule}): unknown category ${JSON.stringify(category)} (expected one of ${LEGAL_FINDING_CATEGORIES.join('|')})`);
  }
  const normalizedOwasp = normalizeOwaspTag(owasp);
  if (normalizedOwasp !== null && !OWASP_TAG_RE.test(normalizedOwasp)) {
    throw new TypeError(`createFinding (${rule}): invalid owasp tag ${JSON.stringify(owasp)} (expected A##[:year], LLM##[:year], ASI##, M#, or CICD-SEC-#)`);
  }
  if (cwe !== null && cwe !== undefined && !/^CWE-\d+$/i.test(String(cwe))) {
    throw new TypeError(`createFinding (${rule}): invalid cwe ${JSON.stringify(cwe)} (expected CWE-<number>)`);
  }
  return {
    file,
    line,
    column,
    severity,
    category,
    rule,
    title,
    description,
    matched,
    confidence,
    cwe,
    owasp: normalizedOwasp,
    ...(eaa ? { eaa } : {}),
    fix,
    evidenceTier,
  };
}

// =============================================================================
// BASE AGENT CLASS
// =============================================================================

export class BaseAgent {
  /**
   * @param {string} name        — Agent name (e.g. 'InjectionTester')
   * @param {string} description — What this agent does
   * @param {string} category    — Finding category for scoring
   */
  constructor(name, description, category) {
    this.name = name;
    this.description = description;
    this.category = category;
  }

  /**
   * Run the agent's analysis on a codebase.
   * Subclasses MUST override this method.
   *
   * @param {object} context — { rootPath, files, recon, options }
   * @returns {Promise<object[]>} — Array of finding objects
   */
  async analyze(_context) {
    throw new Error(`${this.name}.analyze() not implemented`);
  }

  /**
   * Whether this agent should run given the recon results.
   * Override in subclasses to skip irrelevant scans.
   * Default: always run.
   */
  shouldRun(_recon) {
    return true;
  }

  // ── Helpers available to all agents ─────────────────────────────────────────

  /**
   * Discover all scannable files in a directory.
   * Respects SKIP_DIRS, SKIP_EXTENSIONS, and MAX_FILE_SIZE.
   */
  async discoverFiles(rootPath, extraGlobs = ['**/*'], options = {}) {
    const includeTests = options.includeTests !== false;
    const globIgnore = Array.from(SKIP_DIRS).map(dir => `**/${dir}/**`);

    // Respect .gitignore patterns
    const gitignoreGlobs = loadGitignorePatterns(rootPath);
    globIgnore.push(...gitignoreGlobs);

    // Load .praxisignore patterns
    const ignorePatterns = this._loadIgnorePatterns(rootPath);
    for (const p of ignorePatterns) {
      if (p.endsWith('/')) {
        globIgnore.push(`**/${p}**`);
      } else {
        globIgnore.push(`**/${p}`);
        globIgnore.push(p);
      }
    }

    const allFiles = await fg(extraGlobs, {
      cwd: rootPath,
      absolute: true,
      onlyFiles: true,
      ignore: globIgnore,
      dot: true,
    });

    const capped = allFiles.length > MAX_SCAN_FILES ? allFiles.slice(0, MAX_SCAN_FILES) : allFiles;

    return capped.filter(file => {
      const ext = path.extname(file).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) return false;
      const basename = path.basename(file);
      if (SKIP_FILENAMES.has(basename)) return false;
      if (basename.endsWith('.min.js') || basename.endsWith('.min.css')) return false;
      if (!includeTests && TEST_FILE_PATTERNS.some(p => p.test(file))) return false;
      try {
        // Scanner hardening: refuse symlinks (a hostile repo could link to
        // files outside the workspace) and cap file size.
        const lstats = fs.lstatSync(file);
        if (lstats.isSymbolicLink()) return false;
        const stats = fs.statSync(file);
        if (stats.size > MAX_FILE_SIZE) return false;
      } catch {
        return false;
      }
      return true;
    });
  }

  /**
   * Load .praxisignore patterns from the project root.
   */
  _loadIgnorePatterns(rootPath) {
    const ignorePath = path.join(rootPath, '.praxisignore');
    try {
      if (!fs.existsSync(ignorePath)) return [];
      return fs.readFileSync(ignorePath, 'utf-8')
        .split('\n')
        .map(l => l.trim())
        .filter(l => l && !l.startsWith('#'));
    } catch {
      return [];
    }
  }

  /**
   * Get the files this agent should scan.
   * If incremental scanning is active (changedFiles in context), returns only changed files.
   * Otherwise returns all files. Agents that need the full file list can use context.files directly.
   */
  getFilesToScan(context) {
    return context.changedFiles || context.files;
  }

  /**
   * Read a file safely, returning null on failure or when the file exceeds
   * MAX_FILE_SIZE (DES-08: same size protection as discoverFiles).
   */
  readFile(filePath) {
    return readFileCapped(filePath);
  }

  /** Read and JSON-parse a file (size-capped); null on any failure. */
  readJson(filePath) {
    return readJsonCapped(filePath);
  }

  /**
   * Apply the uniform discovery protections to a caller-globbed file list
   * (DES-08): refuse symlinks, cap file size, honor .praxisignore. Agents
   * with their own glob discovery (agent-config surfaces, endpoint configs)
   * route results through here instead of scanning raw glob output.
   */
  filterProtectedFiles(files, rootPath) {
    const ignorePatterns = this._loadIgnorePatterns(rootPath);
    return files.filter(file => {
      try {
        const lst = fs.lstatSync(file);
        if (lst.isSymbolicLink()) return false;
        if (fs.statSync(file).size > MAX_FILE_SIZE) return false;
      } catch {
        return false;
      }
      if (ignorePatterns.length && isPraxisIgnored(file, rootPath, ignorePatterns)) return false;
      return true;
    });
  }

  /**
   * Read a file and return its lines with line numbers.
   */
  readLines(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    return content.split('\n');
  }

  /**
   * Get surrounding code context for a finding.
   */
  getContext(filePath, lineNum, radius = 3) {
    const lines = this.readLines(filePath);
    if (lines.length === 0) return '';
    const start = Math.max(0, lineNum - 1 - radius);
    const end = Math.min(lines.length, lineNum + radius);
    return lines.slice(start, end).join('\n');
  }

  /**
   * Check if a line has the praxis-ignore suppression comment.
   */
  isSuppressed(line) {
    return /praxis-ignore/i.test(line);
  }

  /**
   * Scan file lines against an array of regex patterns.
   * Returns findings for every match.
   */
  scanFileWithPatterns(filePath, patterns) {
    for (const entry of patterns) validateRuleRecord(entry, `${this.name} rule table`);
    const content = this.readFile(filePath);
    if (!content) return [];

    const lines = content.split('\n');
    const findings = [];

    // Rule tables state what a vulnerability looks like, so their prose and
    // patterns match the rules looking for them. Skipping those lines is what
    // stops a self-scan from reporting every rule describing itself.
    const ruleTable = ruleTableLineMask(lines);

    const isMultilinePattern = (p) =>
      Boolean(p.multiline || p.regex?.dotAll || /\\n|\[\\s\\S\]|\\r/.test(p.regex?.source || ''));

    const ext = path.extname(filePath).toLowerCase();
    const supportsFile = (p) => {
      if (!Array.isArray(p.languages) || p.languages.length === 0) return true;
      return p.languages.some(l => {
        const norm = l.startsWith('.') ? l.toLowerCase() : `.${l.toLowerCase()}`;
        return norm === ext;
      });
    };

    const singleLinePatterns = [];
    const multiLinePatterns = [];
    for (const p of patterns) {
      if (!supportsFile(p)) continue;
      if (isMultilinePattern(p)) multiLinePatterns.push(p);
      else singleLinePatterns.push(p);
    }

    const isCommentLine = (l) => /^\s*(?:\/\/|#|\*|\/\*|\*\/|"""|''')/.test(l || '');

    if (singleLinePatterns.length > 0) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (this.isSuppressed(line)) continue;
        if (ruleTable && ruleTable.has(i)) continue;

        for (const p of singleLinePatterns) {
          if (p.skipComments && isCommentLine(line)) continue;
          p.regex.lastIndex = 0;
          let match;
          while ((match = p.regex.exec(line)) !== null) {
            const finding = createFinding({
              file: filePath,
              line: i + 1,
              column: match.index + 1,
              severity: p.severity || 'medium',
              category: this.category,
              rule: p.rule,
              title: p.title,
              description: p.description,
              matched: match[0],
              confidence: p.confidence || 'high',
              cwe: p.cwe || null,
              owasp: p.owasp || null,
              fix: p.fix || null,
              evidenceTier: p.evidenceTier || 'heuristic',
            });
            // Attach surrounding code context (3 lines before/after)
            const start = Math.max(0, i - 3);
            const end = Math.min(lines.length, i + 4);
            finding.codeContext = lines.slice(start, end).map((l, idx) => ({
              line: start + idx + 1,
              text: l,
              highlight: (start + idx) === i,
            }));
            findings.push(finding);
            if (match[0].length === 0) p.regex.lastIndex++;
            if (!p.regex.global) break;
          }
        }
      }
    }

    if (multiLinePatterns.length > 0) {
      for (const p of multiLinePatterns) {
        const flags = p.regex.flags.includes('g') ? p.regex.flags : `${p.regex.flags}g`;
        const scanRe = p.regex.global ? p.regex : new RegExp(p.regex.source, flags);
        scanRe.lastIndex = 0;
        let match;
        while ((match = scanRe.exec(content)) !== null) {
          const lineIdx = content.slice(0, match.index).split('\n').length - 1;
          const line = lines[lineIdx] || '';
          if (!this.isSuppressed(line) && !(ruleTable && ruleTable.has(lineIdx)) && !(p.skipComments && isCommentLine(line))) {
            const lineStart = match.index === 0 ? 0 : content.lastIndexOf('\n', match.index - 1) + 1;
            const finding = createFinding({
              file: filePath,
              line: lineIdx + 1,
              column: match.index - lineStart + 1,
              severity: p.severity || 'medium',
              category: this.category,
              rule: p.rule,
              title: p.title,
              description: p.description,
              matched: match[0],
              confidence: p.confidence || 'high',
              cwe: p.cwe || null,
              owasp: p.owasp || null,
              fix: p.fix || null,
              evidenceTier: p.evidenceTier || 'heuristic',
            });
            const start = Math.max(0, lineIdx - 3);
            const end = Math.min(lines.length, lineIdx + 4);
            finding.codeContext = lines.slice(start, end).map((l, idx) => ({
              line: start + idx + 1,
              text: l,
              highlight: (start + idx) === lineIdx,
            }));
            findings.push(finding);
          }
          if (match[0].length === 0) scanRe.lastIndex++;
        }
      }
    }

    return findings;
  }

  /**
   * Check if content imports or requires a specific module.
   */
  hasImport(content, moduleName) {
    const importRe = new RegExp(
      `(?:import\\s+.*from\\s+['"]${moduleName}['"])|` +
      `(?:require\\s*\\(\\s*['"]${moduleName}['"]\\s*\\))`,
      'g'
    );
    return importRe.test(content);
  }
}

export default BaseAgent;
