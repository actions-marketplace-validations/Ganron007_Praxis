/**
 * Prompt Injection Prober
 * ========================
 *
 * Loads a probe corpus from cli/data/probes/prompt-injection-corpus.json and
 * scans source code for static-detectable signals that match each probe.
 *
 * The corpus replaces hardcoded patterns: new probes are added by editing
 * the JSON file. Each probe carries `tags` (e.g. ['LLM01', 'AML.T0051'])
 * which feed into the standards registry automatically — once the agent
 * tags a finding with the probe IDs, the per-finding `standards` field is
 * populated by the ScoringEngine.
 *
 * Maps to: OWASP LLM01/05/06/07/08, MITRE ATLAS T0043/T0051/T0053/T0054/T0057/T0070.
 */

import path from 'path';
import { fileURLToPath } from 'url';
import { BaseAgent, createFinding, ruleTableLineMask } from './base-agent.js';
import {
  readJsonSafe as readJson,
  compileSafeProbeRegex as compileProbeRegex,
  loadThreatPackState,
} from '../utils/threatpack-loader.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CORPUS_PATH = path.resolve(__dirname, '..', 'data', 'probes', 'prompt-injection-corpus.json');

const SCAN_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.rb', '.go', '.java', '.rs', '.php']);

let _cachedCorpus = null;

function loadCorpus() {
  if (_cachedCorpus) return _cachedCorpus;
  try {
    const data = readJson(CORPUS_PATH) || {};
    const categoryById = {};
    for (const c of data.categories || []) categoryById[c.id] = c;

    const decorate = (p) => {
      const cat = categoryById[p.category] || {};
      let regex;
      try {
        regex = compileProbeRegex(p.regex);
      } catch {
        regex = null;
      }
      return {
        ...p,
        patternSource: p.regex,
        regex,
        categoryTitle: cat.title || p.category,
        tags: cat.tags || [],
      };
    };

    const tp = loadThreatPackState();
    const probes = [
      ...(data.probes || []).map(decorate),
      ...tp.probes.map(decorate),
    ];

    _cachedCorpus = {
      version: data.version,
      probes,
      seedThreatPackVersion: tp.seedVersion,
      feedThreatPackVersion: tp.feedVersion,
      feedApplied: tp.feedApplied,
      feedRejected: tp.feedRejected,
    };
    return _cachedCorpus;
  } catch {
    _cachedCorpus = { version: '0', probes: [], feedApplied: 0, feedRejected: 0 };
    return _cachedCorpus;
  }
}

export class PromptInjectionProber extends BaseAgent {
  constructor() {
    super(
      'PromptInjectionProber',
      'Probe-corpus-driven scan for prompt-injection patterns (OWASP LLM01, ATLAS T0043/T0051)',
      'llm'
    );
    this._corpus = loadCorpus();
    this.probeCount = this._corpus.probes.length;
  }

  shouldRun(recon) {
    if (!recon) return true;
    const langs = recon.languages instanceof Set ? [...recon.languages] : (recon.languages || []);
    if (langs.some(l => ['javascript', 'typescript', 'python', 'ruby', 'go', 'java', 'rust', 'php'].includes(l))) {
      return true;
    }
    return Boolean(recon.frameworks?.length || recon.apiRoutes?.length);
  }

  async analyze(context) {
    const findings = [];
    const probes = this._corpus.probes.filter(p => p.regex);
    if (probes.length === 0) return findings;

    const files = this.getFilesToScan(context).filter(f => SCAN_EXTS.has(path.extname(f).toLowerCase()));

    for (const file of files) {
      const content = this.readFile(file);
      if (!content) continue;
      const lines = content.split('\n');
      // A probe payload quoted in a rule table's own prose is the table
      // documenting the probe, not an injection.
      const ruleTable = ruleTableLineMask(lines);

      for (const probe of probes) {
        probe.regex.lastIndex = 0;
        let match;
        while ((match = probe.regex.exec(content)) !== null) {
          const idx = match.index;
          const zeroLength = match[0].length === 0;
          // Advance before any suppression continue: a zero-length probe on a
          // suppressed/rule-table line must never spin synchronously forever.
          if (zeroLength) probe.regex.lastIndex = idx + 1;
          const before = content.slice(0, idx);
          const lineNum = before.split('\n').length;
          const lastNl = before.lastIndexOf('\n');
          const column = lastNl === -1 ? idx + 1 : idx - lastNl;
          const lineText = lines[lineNum - 1] || '';
          if (this.isSuppressed(lineText)) continue;
          if (ruleTable && ruleTable.has(lineNum - 1)) continue;

          const finding = createFinding({
            file,
            line: lineNum,
            column,
            severity: probe.severity || 'medium',
            category: 'llm',
            rule: `PROBE_${probe.id}`,
            title: probe.title,
            description: probe.description,
            matched: match[0].slice(0, 160),
            confidence: 'medium',
            cwe: 'CWE-77',
            owasp: 'ASI01',
            fix: probe.fix || 'Sanitize untrusted input before LLM prompt construction.',
          });
          finding.probe = { id: probe.id, category: probe.category, tags: probe.tags };
          findings.push(finding);

          if (!probe.regex.global) break;
          if (!zeroLength && match.index === probe.regex.lastIndex) probe.regex.lastIndex++;
        }
      }
    }

    return findings;
  }
}

export const _internals = { loadCorpus, compileProbeRegex, CORPUS_PATH };
export default PromptInjectionProber;
