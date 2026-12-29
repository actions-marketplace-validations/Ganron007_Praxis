/**
 * Praxis Taint Tracker & Dataflow Engine
 * =====================================
 *
 * Performs intra-file source-to-sink dataflow analysis to determine whether
 * dangerous sinks (SQL, Command execution, RAG ingestion, Prompt injection)
 * receive tainted untrusted input or safe/sanitized values.
 */

import { ASTParser } from './parser.js';
import { ScopeTree } from './scope-tree.js';
import { UNTRUSTED_SOURCE_PATTERNS, SANITIZER_PATTERNS, hasUntrustedSource, isSanitizerCall } from './taint-vocab.js';

// =============================================================================
// PATTERNS & REGEXES (ENG-01: canonical vocabulary lives in taint-vocab.js)
// =============================================================================

export const UNTRUSTED_SOURCES = UNTRUSTED_SOURCE_PATTERNS;
export const SANITIZERS = SANITIZER_PATTERNS;

const UNTRUSTED_PARAM_RE = /^(?:req|request|ctx|context|event|evt|input|body|query|params|payload|user|userInput|prompt|cmd|command|url|uri|file|path|arg|args|data|msg|message|raw|untrusted)$/i;

export class TaintTracker {
  /**
   * Analyze dataflow for a finding's code context.
   *
   * @param {object} context — { file, line, matched, code, ast, scopeTree }
   * @returns {object} — { isTainted, isSanitized, isStatic, reason, confidenceAdjustment }
   */
  static evaluateFinding(context) {
    const { line, matched = '', code = '' } = context;
    const lines = code ? code.split('\n') : [];
    const findingLine = lines[line - 1] || matched;

    // ── 1. Comment check ──────────────────────────────────────────────────────
    if (/^\s*(?:\/\/|#|\*|\/\*|<!--)/.test(findingLine)) {
      return {
        isTainted: false,
        isSanitized: true,
        isStatic: true,
        reason: 'Finding is inside a comment line',
        confidenceAdjustment: 'low',
      };
    }

    // ── 2. Direct string literal / constant check ────────────────────────────
    if (/^['"][^'"]*['"]$/.test(matched.trim())) {
      return {
        isTainted: false,
        isSanitized: false,
        isStatic: true,
        reason: 'Value is a static string literal without interpolation',
        confidenceAdjustment: 'low',
      };
    }

    // ── 3. Check for immediate user input on the finding line ─────────────────
    // ENG-01: a sanitizer call on the finding line wins even when the same
    // line also references a source — mirrors DataflowAnalyzer, whose
    // expression evaluator returns sanitized for any sanitizer-wrapped expr.
    const hasDirectUserInput = UNTRUSTED_SOURCES.some(src => src.test(findingLine));
    const hasDirectSanitization = SANITIZERS.some(s => s.regex.test(findingLine));

    if (hasDirectSanitization) {
      return {
        isTainted: false,
        isSanitized: true,
        isStatic: false,
        reason: 'Finding is wrapped in active sanitization/validation logic',
        confidenceAdjustment: 'low',
      };
    }

    // ── 4. AST Scope-based upstream trace ─────────────────────────────────────
    let scopeTree = context.scopeTree;
    if (!scopeTree && code) {
      const parsed = ASTParser.parse(code, context.file || '');
      scopeTree = ScopeTree.build(parsed.ast, code);
    }

    if (scopeTree) {
      const scope = scopeTree.getScopeAt(line);
      const encFn = scopeTree.getEnclosingFunction(line);
      const inTryCatch = scopeTree.isInTryCatch(line);

      // Check the lines within the enclosing scope (not bleeding into other functions)
      const startLine = scope.range.startLine;
      const endLine = Math.min(line, scope.range.endLine);
      const upstreamLines = lines.slice(startLine - 1, endLine - 1);
      const upstreamText = upstreamLines.join('\n');

      const hasScopeUserInput = UNTRUSTED_SOURCES.some(src => src.test(upstreamText));

      // ENG-01: per-variable upstream state (last assignment wins). A
      // sanitizer only suppresses when the variable it sanitized is the
      // one reaching this sink — an unrelated sanitize() call elsewhere in
      // scope must not blindly clear a tainted finding.
      const varStates = new Map();
      for (const upLine of upstreamLines) {
        const am = upLine.match(/(?:^|[;,\s])(?:const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]*)\s*\+?=(?!=)\s*(.+)$/);
        if (!am) continue;
        const [, varName, rhs] = am;
        const rhsSanitized = isSanitizerCall(rhs);
        const rhsIds = rhs.match(/[A-Za-z_$][\w$]*/g) || [];
        const rhsTainted = !rhsSanitized && (hasUntrustedSource(rhs) || rhsIds.some(id => varStates.get(id)?.tainted));
        varStates.set(varName, { tainted: rhsTainted, sanitized: rhsSanitized });
      }
      // Identifiers reaching the sink: strip literal text (a SQL string
      // containing the word `name` must not match variable `name`), keeping
      // template interpolations — same discipline as DataflowAnalyzer.
      const sinkExprText = findingLine
        .replace(/`(?:\\.|[^`\\]|\$\{[^}]*\})*`/g, m => [...m.matchAll(/\$\{([^}]*)\}/g)].map(x => x[1]).join(' '))
        .replace(/'(?:\\.|[^'\\])*'/g, "''")
        .replace(/"(?:\\.|[^"\\])*"/g, '""');
      const sinkIds = [...new Set(sinkExprText.match(/[A-Za-z_$][\w$]*/g) || [])];
      const referenced = sinkIds.map(id => varStates.get(id)).filter(Boolean);
      const referencedTainted = referenced.some(s => s.tainted);
      const sanitizedVars = sinkIds.filter(id => varStates.get(id)?.sanitized);
      if (!referencedTainted && sanitizedVars.length > 0 && !hasDirectUserInput) {
        return {
          isTainted: false,
          isSanitized: true,
          isStatic: false,
          sanitizer: 'sanitizer-call',
          reason: `Sink receives sanitized variable(s) [${sanitizedVars.join(', ')}]`,
          confidenceAdjustment: 'downgrade',
        };
      }

      const idMatches = matched.match(/[a-zA-Z_$][a-zA-Z0-9_$]*/g) || [];
      const referencedTaintedParam = encFn?.params?.some(
        p => UNTRUSTED_PARAM_RE.test(p) && (idMatches.includes(p) || findingLine.includes(p))
      );

      if (hasScopeUserInput || hasDirectUserInput || referencedTaintedParam) {
        return {
          isTainted: true,
          isSanitized: false,
          isStatic: false,
          inTryCatch,
          reason: 'Untrusted user input flows into this sink within function scope',
          confidenceAdjustment: 'confirm',
        };
      }

      // Check if variables referenced in matched text are static in scope
      const staticVars = idMatches.filter(id => scopeTree.isVariableStatic(id, line));
      if (staticVars.length > 0 && !hasScopeUserInput) {
        return {
          isTainted: false,
          isSanitized: false,
          isStatic: true,
          reason: `Referenced variable(s) [${staticVars.join(', ')}] are statically initialized constants`,
          confidenceAdjustment: 'downgrade',
        };
      }
    }

    // Default neutral
    return {
      isTainted: hasDirectUserInput,
      isSanitized: hasDirectSanitization,
      isStatic: false,
      reason: 'Standard pattern match',
      confidenceAdjustment: null,
    };
  }
}

export default TaintTracker;
