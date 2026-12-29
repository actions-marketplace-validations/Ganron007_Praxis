/**
 * VerifierAgent — Second-Pass Finding Confirmation
 * ==================================================
 *
 * Runs after all agents complete. Takes high-confidence findings
 * and attempts to confirm or downgrade them by analyzing surrounding
 * code context.
 *
 * Checks:
 *   - Is the flagged value static/hardcoded or dynamic (from user input)?
 *   - Is there upstream sanitization or validation?
 *   - Is the code inside error handling that neutralizes it?
 *   - Is the finding in dead/unreachable code?
 *
 * Impact: Unverified findings get downgraded one confidence level.
 */

import { readFileCapped } from './base-agent.js';
import { ASTParser, ScopeTree, TaintTracker, GuardrailDetector } from '../core/ast/index.js';
import { untrustedSourceKind } from '../core/ast/taint-vocab.js';

// =============================================================================
// HEURISTIC PATTERNS
// =============================================================================
//
// ENG-01: the local USER_INPUT_SOURCES / SANITIZATION_PATTERNS lists are
// gone — sources and sanitizers come from the shared vocabulary in
// cli/core/ast/taint-vocab.js. In particular `process.env`/`getenv` are
// operator config, not attacker input, and no longer confirm findings.

/** Error handling wrappers — findings inside these are less exploitable */
const ERROR_HANDLING_PATTERNS = [
  /}\s*catch\s*\(/,
  /\.catch\s*\(/,
  /try\s*\{/,
  /if\s*\(\s*err/,
  /on\s*\(\s*['"]error['"]/,
  /\.on\s*\(\s*['"]error['"]/,
];

// =============================================================================
// VERIFIER AGENT
// =============================================================================

export class VerifierAgent {
  constructor() {
    this.name = 'VerifierAgent';
    this.description = 'Second-pass verification of findings';
  }

  /**
   * Verify an array of findings by analyzing surrounding code context.
   * Returns findings with added `verified` and `verifierNote` fields.
   *
   * @param {object[]} findings — Findings from all agents (post-dedup)
   * @param {object}   _options  — { verbose }
   * @returns {object[]} — Findings with verification metadata
   */
  verify(findings, options = {}) {
    const fileCache = new Map();
    const astCache = new Map();
    const checkMedium = options.verifyMedium === true;

    for (const finding of findings) {
      // Verify critical/high findings, and optionally medium findings when enabled by orchestrator
      const eligible = finding.severity === 'critical'
        || finding.severity === 'high'
        || (checkMedium && finding.severity === 'medium');
      if (!eligible) {
        finding.verified = null; // not checked
        continue;
      }

      const result = this._verifyFinding(finding, fileCache, astCache);
      finding.verified = result.verified;
      finding.verifierNote = result.note;
      // ENG-03: VerifierAgent-confirmed findings are proven-tier.
      if (result.verified === true) finding.evidenceTier = 'proven';

      // Downgrade unverified findings one confidence level (null means skipped/N/A)
      if (result.verified === false) {
        if (finding.confidence === 'high') finding.confidence = 'medium';
        else if (finding.confidence === 'medium') finding.confidence = 'low';
      }
    }

    return findings;
  }

  /**
   * Verify a single finding by reading surrounding code and running AST taint analysis.
   */
  _verifyFinding(finding, fileCache, astCache = new Map()) {
    const { file, line, matched } = finding;
    if (!file || !line) {
      return { verified: null, note: 'Missing file or line info' };
    }
    if (/\.(?:md|mdx|txt|rst|adoc)$/i.test(file)) {
      return { verified: false, note: 'Finding is in documentation/markdown file rather than executable code' };
    }

    // Read the file (cached)
    let content;
    let lines;
    let scopeTree;
    if (fileCache.has(file)) {
      content = fileCache.get(file);
      lines = content.split('\n');
      scopeTree = astCache.get(file);
    } else {
      try {
        content = readFileCapped(file);
        if (content === null) throw new Error('unreadable file');
        lines = content.split('\n');
        fileCache.set(file, content);

        const parsed = ASTParser.parse(content, file);
        scopeTree = ScopeTree.build(parsed.ast, content);
        astCache.set(file, scopeTree);
      } catch {
        return { verified: null, note: 'Could not read file' };
      }
    }

    // ── AST Step 1: AI Guardrail / Defense framework check ──────────────────
    const protection = GuardrailDetector.checkProtection(finding, content);
    if (protection.isProtected) {
      return {
        verified: false,
        note: `Mitigated: ${protection.reason}`,
      };
    }

    // ── AST Step 2: Dataflow & Taint Tracker Evaluation ──────────────────────
    const taintEval = TaintTracker.evaluateFinding({
      file,
      line,
      matched,
      code: content,
      scopeTree,
    });

    if (taintEval.isSanitized) {
      return {
        verified: false,
        note: taintEval.reason || 'Sanitization detected in AST scope',
      };
    }

    if (taintEval.isStatic) {
      return {
        verified: false,
        note: taintEval.reason || 'Value appears to be static constant',
      };
    }

    // Get scope boundaries
    const scope = scopeTree ? scopeTree.getScopeAt(line) : null;
    const startLine = scope ? Math.max(0, scope.range.startLine - 1) : Math.max(0, line - 16);
    const beforeText = lines.slice(startLine, Math.max(startLine, line - 1)).join('\n');

    // ── Check 3: Is dead code? ──────────────────────────────────────────────
    const isDeadCode = this._isDeadCode(lines, line);
    if (isDeadCode) {
      return {
        verified: false,
        note: 'Finding appears to be in unreachable code (after return/throw)',
      };
    }

    // ── Check 4: Error handling wrapper ─────────────────────────────────────
    const lastTry = beforeText.lastIndexOf('try');
    const lastCatch = Math.max(
      beforeText.lastIndexOf('catch'),
      beforeText.lastIndexOf('except'),
      beforeText.lastIndexOf('finally')
    );
    const inErrorHandler = (lastTry !== -1 && lastTry > lastCatch)
      || (ERROR_HANDLING_PATTERNS.some(p => p.test(lines.slice(Math.max(startLine, line - 4), line).join('\n')))
        && !/\b(?:catch|except|finally)\b/.test(lines.slice(Math.max(startLine, line - 2), line - 1).join('\n')));
    if (inErrorHandler) {
      return {
        verified: false,
        note: 'Finding is inside error handling context, reducing exploitability',
      };
    }

    // ── Check 5: Confirmed user input ───────────────────────────────────────
    // ENG-01: confirm only on untrusted sources upstream of (or on) the
    // finding line — never on sources appearing after it, and never on
    // process.env/getenv (config, not attacker input; excluded from vocab).
    const upstreamPlusLine = lines.slice(startLine, line).join('\n');
    if (taintEval.isTainted || untrustedSourceKind(upstreamPlusLine)) {
      return {
        verified: true,
        note: 'User input flows to this sink within enclosing scope',
      };
    }

    // Default: cannot determine, keep as-is
    return {
      verified: null,
      note: 'Could not determine verification status from code context',
    };
  }

  /**
   * Check if a line is after a return/throw (dead code).
   */
  _isDeadCode(lines, lineNum) {
    // Check the 5 lines before the finding for return/throw
    for (let i = Math.max(0, lineNum - 6); i < lineNum - 1; i++) {
      const l = lines[i]?.trim() || '';
      // If a return/throw is found and there's no conditional/block opener after
      if (/^(?:return\s|throw\s|process\.exit)/.test(l)) {
        // Check if there's a } or else between the return and our line
        const between = lines.slice(i + 1, lineNum - 1).join('\n');
        if (!/[{}]|else|case/.test(between)) {
          return true;
        }
      }
    }
    return false;
  }
}

export default VerifierAgent;
