/**
 * Praxis AST & Dataflow Engine
 * =============================
 *
 * Unified export surface for:
 * - ASTParser (Acorn ESTree for JS/TS with custom-parser fallback; custom tokenizer for Python)
 * - ScopeTree (lexical scope tree & symbol resolution)
 * - TaintTracker (source-to-sink dataflow analysis)
 * - GuardrailDetector (AI runtime defense & guardrail detection)
 */

import { ASTParser, Tokenizer, TokenType, NodeType } from './parser.js';
import { ScopeTree, Scope, ScopeType } from './scope-tree.js';
import { TaintTracker, UNTRUSTED_SOURCES, SANITIZERS } from './taint-tracker.js';
import { GuardrailDetector, GUARDRAIL_FRAMEWORKS } from './guardrail-detector.js';
import { DataflowAnalyzer } from './dataflow.js';
import { UNTRUSTED_SOURCE_PATTERNS, SANITIZER_PATTERNS, untrustedSourceKind, hasUntrustedSource, findSanitizer } from './taint-vocab.js';

export {
  ASTParser, Tokenizer, TokenType, NodeType,
  ScopeTree, Scope, ScopeType,
  TaintTracker, UNTRUSTED_SOURCES, SANITIZERS,
  GuardrailDetector, GUARDRAIL_FRAMEWORKS,
  DataflowAnalyzer,
  UNTRUSTED_SOURCE_PATTERNS, SANITIZER_PATTERNS, untrustedSourceKind, hasUntrustedSource, findSanitizer,
};

export default {
  ASTParser,
  Tokenizer,
  TokenType,
  NodeType,
  ScopeTree,
  Scope,
  ScopeType,
  TaintTracker,
  UNTRUSTED_SOURCES,
  SANITIZERS,
  GuardrailDetector,
  GUARDRAIL_FRAMEWORKS,
  DataflowAnalyzer,
  UNTRUSTED_SOURCE_PATTERNS,
  SANITIZER_PATTERNS,
  untrustedSourceKind,
  hasUntrustedSource,
  findSanitizer,
};
