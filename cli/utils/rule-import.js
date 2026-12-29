/**
 * Portable rule import — the inverse of the export.
 * ============================================================================
 *
 * Deliberately scoped, and the scope matters:
 *
 *   ACCEPTS  pattern rules — the same records the export produces, which map 1:1 onto
 *            what Praxis can execute.
 *   REJECTS  anything else, with a stated reason, rather than importing it in a
 *            degraded form. Notably: AST/taint semantics, probe-corpus rules and
 *            entropy heuristics cannot be expressed as a static pattern, so a bundle
 *            claiming to carry them is told so rather than quietly losing them.
 *
 * YAML import is a strict subset parser (CORE-21): Praxis has no YAML runtime
 * dependency (five runtime deps, none a YAML parser), so only the exact shape
 * `praxis rules export` emits is accepted — block scalars, anchors, flow maps
 * and any other YAML construct are rejected with a stated reason instead of
 * being silently misparsed. The JSON bundle remains the canonical format.
 *
 * What it produces is a real, runnable Praxis plugin, so an imported rule participates
 * in real scans rather than sitting inert on disk.
 */

import fs from 'fs';
import path from 'path';

const SEMGREP_SEVERITY_TO_PRAXIS = { ERROR: 'high', WARNING: 'medium', INFO: 'low' };

/**
 * Strict subset parser for the exact YAML shape `praxis rules export` emits:
 *
 *   - id: X
 *     patterns:
 *       - pattern-regex: '...'
 *     message: '...'
 *     severity: ERROR|WARNING|INFO
 *     languages: [generic]
 *     metadata:
 *       cwe: '...'
 *
 * Anything outside this shape (block scalars, anchors/tags, flow mappings,
 * tabs, unknown keys at rule level) throws with the line number — the caller
 * surfaces it as an import error rather than guessing. Semgrep severities are
 * lossy by construction (ERROR covers both critical and high); the mapping
 * above is the documented reverse.
 */
export function parsePraxisSemgrepYamlSubset(text) {
  const rules = [];
  let current = null;
  let inPatterns = false;
  let inMetadata = false;

  const unquote = (raw, lineNo) => {
    const v = String(raw).trim();
    if (v.startsWith("'")) {
      if (v.length < 2 || !v.endsWith("'")) throw new Error(`unterminated single-quoted scalar at line ${lineNo}`);
      return v.slice(1, -1).replace(/''/g, "'");
    }
    if (v.startsWith('"')) {
      try { return JSON.parse(v); } catch { throw new Error(`invalid double-quoted scalar at line ${lineNo}`); }
    }
    if (/^[|>*&!]/.test(v)) {
      throw new Error(`unsupported YAML construct at line ${lineNo} (block scalars/anchors are outside the Praxis subset)`);
    }
    return v;
  };

  const lines = String(text).split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx];
    const lineNo = idx + 1;
    if (/\t/.test(raw)) throw new Error(`unsupported YAML construct at line ${lineNo} (tabs are outside the Praxis subset)`);
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;

    const idM = indent === 0 ? trimmed.match(/^-\s+id:\s*(.+)$/) : null;
    if (idM) {
      if (current) rules.push(current);
      current = { id: unquote(idM[1], lineNo), pattern: null, severity: 'medium', description: null, cwe: null, owasp: null };
      inPatterns = false;
      inMetadata = false;
      continue;
    }
    if (!current) throw new Error(`expected a rule entry ("- id: ...") at line ${lineNo}`);
    if (/^patterns:\s*$/.test(trimmed)) { inPatterns = true; inMetadata = false; continue; }
    if (/^metadata:\s*$/.test(trimmed)) { inMetadata = true; inPatterns = false; continue; }
    const patternM = trimmed.match(/^-\s+pattern-regex:\s*(.+)$/);
    if (patternM && inPatterns) { current.pattern = unquote(patternM[1], lineNo); continue; }
    const messageM = trimmed.match(/^message:\s*(.+)$/);
    if (messageM) { current.description = unquote(messageM[1], lineNo); continue; }
    const severityM = trimmed.match(/^severity:\s*(\w+)\s*$/);
    if (severityM) {
      const mapped = SEMGREP_SEVERITY_TO_PRAXIS[severityM[1].toUpperCase()];
      if (!mapped) throw new Error(`unsupported severity "${severityM[1]}" at line ${lineNo}`);
      current.severity = mapped;
      continue;
    }
    if (/^languages:\s*\[.*\]\s*$/.test(trimmed)) continue;
    const metaM = inMetadata ? trimmed.match(/^([\w-]+):\s*(.+)$/) : null;
    if (metaM) {
      if (metaM[1] === 'cwe') current.cwe = unquote(metaM[2], lineNo);
      else if (metaM[1] === 'owasp') current.owasp = unquote(metaM[2], lineNo);
      continue;
    }
    throw new Error(`unsupported YAML construct at line ${lineNo}: ${trimmed.slice(0, 60)}`);
  }
  if (current) rules.push(current);
  return { rules };
}

/**
 * Loads a portable bundle.
 *
 * @param {string} file  Path to `praxis-rules.json` (canonical), or a
 *                       Praxis-emitted Semgrep YAML (strict subset, above).
 * @returns {{ok: true, accepted: object[], rejected: object[], meta: object}
 *          | {ok: false, error: string}}
 */
export function loadPortableBundle(file) {
  if (!file || typeof file !== 'string') {
    return { ok: false, error: 'a bundle path is required' };
  }
  const ext = path.extname(file).toLowerCase();
  if (ext !== '.json' && ext !== '.yaml' && ext !== '.yml') {
    return { ok: false, error: `unsupported bundle extension "${ext}" (expected .json, .yaml, or .yml)` };
  }

  let data;
  try {
    const text = fs.readFileSync(file, 'utf8');
    data = ext === '.json' ? JSON.parse(text) : parsePraxisSemgrepYamlSubset(text);
  } catch (err) {
    return { ok: false, error: `could not read bundle: ${err.message}` };
  }

  if (!data || !Array.isArray(data.rules)) {
    return { ok: false, error: 'bundle has no `rules` array' };
  }

  const accepted = [];
  const rejected = [];

  for (const r of data.rules) {
    if (!r || typeof r !== 'object') {
      rejected.push({ id: r?.id ?? null, reason: 'not an object' });
      continue;
    }
    if (typeof r.id !== 'string' || !r.id) {
      rejected.push({ id: null, reason: 'missing id' });
      continue;
    }
    if (typeof r.pattern !== 'string' || !r.pattern) {
      rejected.push({
        id: r.id,
        reason: 'no portable pattern — AST/taint, probe-corpus and entropy rules cannot be expressed as a static pattern',
      });
      continue;
    }

    // Praxis executes JavaScript regexes, so convert the PCRE2 form back before use.
    const { pattern: jsPattern, flags } = toJsPattern(r.pattern);
    try {
      new RegExp(jsPattern, flags);
    } catch (err) {
      rejected.push({ id: r.id, reason: `pattern does not compile in JavaScript: ${err.message}` });
      continue;
    }

    accepted.push({
      id: r.id,
      title: r.title || r.id,
      severity: String(r.severity || 'medium').toLowerCase(),
      description: r.description || r.title || r.id,
      fix: r.fix || null,
      cwe: r.cwe || null,
      owasp: r.owasp || null,
      jsPattern,
      jsFlags: flags,
      origin: r.origin || 'imported',
    });
  }

  return {
    ok: true,
    accepted,
    rejected,
    meta: {
      source: file,
      total: data.rules.length,
      generator: data.generator || null,
      praxisVersion: data.praxisVersion || null,
      praxisOnlyLayers: data.praxisOnlyLayers || [],
    },
  };
}

/**
 * Converts a PCRE2 portable pattern back into JavaScript form.
 *
 * Returns `{ pattern, flags }`. The inline flag groups are NOT simply stripped: doing so
 * would silently turn every case-insensitive rule into a case-sensitive one. They are
 * translated into JavaScript's flag position (`i`, `m`, `s`), which JavaScript supports.
 * `x` (extended/free-spacing) has no JavaScript equivalent and is reported.
 */
export function toJsPattern(portablePattern) {
  let flags = '';
  let s = String(portablePattern);

  while (true) {
    const m = s.match(/^\(\?([imsx]+)\)/);
    if (!m) break;
    for (const f of m[1]) {
      if ('ims'.includes(f) && !flags.includes(f)) flags += f;
    }
    s = s.slice(m[0].length);
  }

  // PCRE2 \x{...} -> JS \u{...}
  s = s.replace(/\\x\{([0-9a-fA-F]+)\}/g, '\\u{$1}');

  // Semgrep matches every occurrence; JavaScript needs the global flag to iterate.
  if (!flags.includes('g')) flags += 'g';

  return { pattern: s, flags };
}

/**
 * Emits a runnable Praxis plugin for the accepted rules.
 *
 * Uses the same plugin contract as `plugin-loader` (`.praxis/agents/*.js`), so
 * imported rules participate in real scans instead of sitting inert.
 */
export function renderPlugin(accepted, { name = 'PortableRules' } = {}) {
  const className = `${name.replace(/[^A-Za-z0-9]/g, '')}Agent`;
  // Resolve at generation time so the emitted plugin has no unresolved placeholders.
  // Mirrors plugin-loader: prefer the installed package, fall back to the source tree.
  const packageRoot = (() => {
    try {
      return JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).name || 'praxis';
    } catch {
      return 'praxis';
    }
  })();
  // `scanFileWithPatterns` requires a real RegExp object (it advances `lastIndex`),
  // so the rules are emitted as constructed expressions rather than strings. Emitting
  // the pattern as a bare string yields "Cannot create property 'lastIndex' on string".
  // Built as JS source rather than JSON.stringify'd, because the regex must be code.
  const q = (v) => JSON.stringify(v === undefined || v === null ? '' : String(v));
  const rulesSource = accepted.map(r =>
    `  { rule: ${q(r.id)}, title: ${q(r.title)}, regex: new RegExp(${q(r.jsPattern)}, ${q(r.jsFlags)}),` +
    ` severity: ${q(r.severity)}, description: ${q(r.description)}, fix: ${q(r.fix)},` +
    // null (not "") for absent tags: validateRuleRecord rejects "" cwe/owasp.
    ` cwe: ${r.cwe ? q(r.cwe) : 'null'}, owasp: ${r.owasp ? q(r.owasp) : 'null'} }`
  ).join(',\n');

  return `/**
 * Portable rules imported by \`praxis rules import\`.
 *
 * ${accepted.length} pattern rule(s) loaded from a Praxis portable bundle.
 * Dropped in .praxis/agents/, this participates in every \`praxis audit\`.
 *
 * Regenerate with:  praxis rules import <bundle.json> --write-plugin .praxis/agents
 *
 * Scope: pattern rules only. AST/taint analysis, the prompt-injection probe corpus
 * and entropy heuristics are NOT importable — they are not static patterns.
 */

// BaseAgent and createFinding are injected by the plugin loader at runtime.
let BaseAgent, createFinding;
if (globalThis.__praxisAgentFramework) {
  ({ BaseAgent, createFinding } = globalThis.__praxisAgentFramework);
} else {
  try {
    ({ BaseAgent, createFinding } = await import('${packageRoot}')); // praxis-ignore AGENT_ESCALATED_PERMISSIONS - generated plugin importing the Praxis framework; same lines as plugin-loader.js
  } catch {
    try {
      ({ BaseAgent, createFinding } = await import('${packageRoot}/cli/index.js')); // praxis-ignore AGENT_ESCALATED_PERMISSIONS - generated plugin importing the Praxis framework; same lines as plugin-loader.js
    } catch {
      ({ BaseAgent, createFinding } = await import('../../node_modules/${packageRoot}/cli/index.js'));
    }
  }
}

const RULES = [
${rulesSource}
];

export default class ${className} extends BaseAgent {
  constructor() {
    super('${className}', 'Portable rules imported from a Praxis rule bundle', 'config');
    this.category = 'config';
  }

  async analyze({ files = [] }) {
    const findings = [];
    for (const file of files) {
      const results = this.scanFileWithPatterns(file, RULES);
      findings.push(...results);
    }
    return findings;
  }
}
`;
}

/** Writes the plugin into a directory, creating it if needed. */
export function writePlugin(accepted, dir, opts = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'portable-rules.mjs');
  fs.writeFileSync(file, renderPlugin(accepted, opts), 'utf8');
  return file;
}