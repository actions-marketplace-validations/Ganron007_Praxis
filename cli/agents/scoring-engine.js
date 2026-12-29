/**
 * Enhanced Scoring Engine
 * ========================
 *
 * Risk-based scoring with 8 categories, EPSS integration,
 * KEV flagging, and historical trend tracking.
 *
 * Score = 100 - sum(category deductions)
 * Each category has a weight and max deduction cap.
 */

import { getComplianceSummary, getAgenticSummary, enrichAgenticRisk } from '../utils/compliance-map.js';
import { mapFindingToStandards, getStandardsSummary } from '../utils/standards/index.js';
import { appendScoreHistory, loadRawHistory, getScoreTrend } from '../utils/score-history.js';
import { CANONICAL_CATEGORIES, CATEGORY_ALIASES, LEGAL_FINDING_CATEGORIES } from './base-agent.js';

// =============================================================================
// SCORING CONFIGURATION
// =============================================================================

// ENG-03 weights (sum strictly 100): llm elevated above its old 12 to 20
// (AI findings are now the largest single scored surface), secrets kept at
// 15, injection 15, auth 13, deps 11, supply-chain 11, api 8, config 7.
// Every category also carries a small `low: 1` deduction so low-severity
// floods are scored (bounded by the per-category cap) without tanking
// otherwise-clean repos.
const CATEGORIES = {
  secrets:       { weight: 15, label: 'Secrets',                deductions: { critical: 25, high: 15, medium: 5, low: 1 } },
  injection:     { weight: 15, label: 'Code Vulnerabilities',   deductions: { critical: 20, high: 10, medium: 3, low: 1 } },
  deps:          { weight: 11, label: 'Dependencies',           deductions: { critical: 20, high: 10, medium: 5, moderate: 5, low: 1 } },
  auth:          { weight: 13, label: 'Auth & Access Control',  deductions: { critical: 20, high: 10, medium: 3, low: 1 } },
  config:        { weight: 7,  label: 'Configuration',          deductions: { critical: 15, high: 8,  medium: 3, low: 1 } },
  'supply-chain':{ weight: 11, label: 'Supply Chain',           deductions: { critical: 15, high: 8,  medium: 3, low: 1 } },
  api:           { weight: 8,  label: 'API Security',           deductions: { critical: 15, high: 8,  medium: 3, low: 1 } },
  llm:           { weight: 20, label: 'AI/LLM Security',        deductions: { critical: 15, high: 8,  medium: 3, low: 1 } },
};

// Legal non-canonical categories + resolution live in base-agent.js
// (CATEGORY_ALIASES / LEGAL_FINDING_CATEGORIES) so createFinding and the
// scorer enforce one shared enum (DES-05). Re-exported under the old name.
const FALLBACK_CATEGORY_MAP = CATEGORY_ALIASES;

// The scoring buckets defined below must be exactly the canonical set —
// drift here is a programming error, so fail at import time.
for (const key of CANONICAL_CATEGORIES) {
  if (!CATEGORIES[key]) throw new Error(`ScoringEngine: canonical category "${key}" missing from CATEGORIES`);
}
for (const key of Object.keys(CATEGORIES)) {
  if (!CANONICAL_CATEGORIES.includes(key)) throw new Error(`ScoringEngine: non-canonical category "${key}" in CATEGORIES`);
}

const GRADES = [  { min: 90, letter: 'A', label: 'Ship it!',                    color: 'green' },
  { min: 75, letter: 'B', label: 'Minor issues to review',       color: 'cyan' },
  { min: 60, letter: 'C', label: 'Fix before shipping',          color: 'yellow' },
  { min: 40, letter: 'D', label: 'Significant security risks',   color: 'red' },
  { min: 0,  letter: 'F', label: 'Not safe to ship',             color: 'red' },
];

// =============================================================================
// SCORING ENGINE
// =============================================================================

export class ScoringEngine {
  /**
   * Compute the security score from agent findings + dependency vulnerabilities.
   *
   * @param {object[]} findings   — Array of finding objects from agents
   * @param {object[]} depVulns   — Array of dependency CVE objects
   * @returns {object}            — { score, grade, categories, breakdown }
   */
  compute(findings = [], depVulns = []) {
    const categoryResults = {};

    // Initialize all categories
    for (const [key, config] of Object.entries(CATEGORIES)) {
      categoryResults[key] = {
        label: config.label,
        weight: config.weight,
        counts: { critical: 0, high: 0, medium: 0, low: 0 },
        deduction: 0,
        maxDeduction: config.weight, // Cap at category weight
        findings: [],
      };
    }

    // ── Enrich findings with OWASP Agentic AI Top 10 metadata ──────────────
    for (const finding of findings) {
      enrichAgenticRisk(finding);
      finding.standards = mapFindingToStandards(finding);
    }

    // ── Classify findings into categories ─────────────────────────────────────
    for (const finding of findings) {
      const cat = this.resolveCategory(finding.category);
      if (!cat || !categoryResults[cat]) continue;

      const sev = finding.severity || 'medium';
      categoryResults[cat].counts[sev] = (categoryResults[cat].counts[sev] || 0) + 1;
      categoryResults[cat].findings.push(finding);
    }

    // ── Add dependency vulnerabilities ────────────────────────────────────────
    for (const vuln of depVulns) {
      const sev = vuln.severity || 'medium';
      categoryResults.deps.counts[sev] = (categoryResults.deps.counts[sev] || 0) + 1;
    }

    // ── Compute deductions per category (confidence × evidence-tier weighted) ──
    const CONFIDENCE_MULTIPLIER = { high: 1.0, medium: 0.6, low: 0.3 };
    // ENG-03: proven findings deduct at full strength; advisory findings
    // alone cannot tank a repo. Missing tier (legacy/raw findings) counts
    // as heuristic.
    const TIER_MULTIPLIER = { proven: 1.0, heuristic: 0.85, advisory: 0.5 };

    for (const [key, config] of Object.entries(CATEGORIES)) {
      const result = categoryResults[key];
      let deduction = 0;

      // Count-based deductions for deps (no per-finding confidence)
      for (const [sev, pts] of Object.entries(config.deductions)) {
        if (key === 'deps') {
          deduction += (result.counts[sev] || 0) * pts;
        }
      }

      // Per-finding confidence-weighted deductions for agent findings
      if (key !== 'deps') {
        for (const finding of result.findings) {
          const sev = finding.severity || 'medium';
          const pts = config.deductions[sev] || 0;
          const confidence = finding.confidence || 'high';
          const multiplier = CONFIDENCE_MULTIPLIER[confidence] || 1.0;
          const tierMultiplier = TIER_MULTIPLIER[finding.evidenceTier] ?? TIER_MULTIPLIER.heuristic;
          deduction += pts * multiplier * tierMultiplier;
        }
      }

      result.deduction = Math.min(deduction, result.maxDeduction);
    }

    // ── Compute total score ───────────────────────────────────────────────────
    const totalDeduction = Object.values(categoryResults).reduce(
      (sum, r) => sum + r.deduction, 0
    );
    const score = Math.max(0, 100 - totalDeduction);
    const grade = GRADES.find(g => score >= g.min);

    // ── Compliance mapping ─────────────────────────────────────────────────
    let compliance;
    try {
      compliance = getComplianceSummary(findings);
    } catch {
      compliance = null;
    }

    // ── OWASP Agentic AI Top 10 summary ──────────────────────────────────
    let agenticSummary;
    try {
      agenticSummary = getAgenticSummary(findings);
    } catch {
      agenticSummary = null;
    }

    // ── AI security standards summary (OWASP LLM, ATLAS, NIST AI 600-1, ...)
    let standardsSummary;
    try {
      standardsSummary = getStandardsSummary(findings);
    } catch {
      standardsSummary = null;
    }

    const tierCounts = { proven: 0, heuristic: 0, advisory: 0 };
    for (const f of findings) {
      const t = f.evidenceTier === 'proven' || f.evidenceTier === 'advisory' ? f.evidenceTier : 'heuristic';
      tierCounts[t]++;
    }

    return {
      score,
      grade,
      categories: categoryResults,
      tierCounts,
      totalFindings: findings.length,
      totalDepVulns: depVulns.length,
      compliance,
      agenticSummary,
      standardsSummary,
    };
  }

  /**
   * Map a finding category to a scoring category.
   */
  resolveCategory(findingCategory) {
    if (CATEGORIES[findingCategory]) return findingCategory;
    if (FALLBACK_CATEGORY_MAP[findingCategory] !== undefined) {
      return FALLBACK_CATEGORY_MAP[findingCategory];
    }
    // Fail fast (DES-05): an unrecognized category is a programming error in
    // the producing agent, not a scoring decision. createFinding rejects
    // these at creation time; this guards findings built outside it.
    throw new TypeError(`Unknown finding category ${JSON.stringify(findingCategory)} (expected one of ${LEGAL_FINDING_CATEGORIES.join('|')})`);
  }

  /**
   * Save score to history file for trend tracking.
   */
  saveToHistory(rootPath, scoreResult, suppressions = null, options = {}) {
    appendScoreHistory(rootPath, scoreResult, suppressions, options);
  }

  /**
   * Load score history for trend display.
   */
  loadHistory(rootPath, options = {}) {
    return loadRawHistory(rootPath, options);
  }

  /**
   * Get trend summary comparing current to last scan.
   */
  getTrend(rootPath, currentScore, options = {}) {
    return getScoreTrend(rootPath, currentScore, options);
  }
}

export { GRADES, CATEGORIES, FALLBACK_CATEGORY_MAP };
export default ScoringEngine;
