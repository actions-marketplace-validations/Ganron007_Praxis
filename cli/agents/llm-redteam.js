/**
 * Praxis LLM Integration & Code-Surface Security Scanner
 * ======================================================
 *
 * Provides static code-surface auditing for LLM/GenAI integrations
 * (`LLMIntegrationScanner`) across JavaScript, TypeScript, and Python:
 *   - Unvalidated prompt interpolation (LLM01)
 *   - Client-side & hardcoded secrets in system prompts (LLM07)
 *   - LLM completion outputs passed into dangerous execution/SQL/SSRF/SSTI sinks (LLM05)
 *   - Unbounded consumption / missing max_tokens & timeouts on SDK calls (LLM10)
 *   - Missing LLM guardrails / structured output enforcement on inference calls (LLM01/LLM09)
 *
 * Note: Active runtime pentesting / live endpoint red-teaming belongs in RedStrike.
 * (The deprecated `praxis redteam` endpoint prober and its `LLMRedTeamEngine`
 * were removed in v2.0.0 — `CORE-10`.)
 */

import path from 'path';
import { BaseAgent, createFinding, ruleTableLineMask } from './base-agent.js';
import { GuardrailDetector } from '../core/ast/guardrail-detector.js';
import { ASTParser } from '../core/ast/parser.js';
import { ScopeTree } from '../core/ast/scope-tree.js';
import { DataflowAnalyzer } from '../core/ast/dataflow.js';

// =============================================================================
// 1. STATIC SCANNER AGENT & PATTERNS
// =============================================================================

export const STATIC_PATTERNS = [
  {
    rule: 'LLM_OUTPUT_TO_EVAL',
    title: 'LLM Output Passed to eval() / Function()',
    regex: /\b(?:eval|Function|exec|execSync)\s*\(\s*(?:completion|response|result|output|llmOutput|res\.data|\w+\.content)/g,
    severity: 'critical',
    cwe: 'CWE-95',
    owasp: 'LLM02:2025',
    description: 'LLM completion output passed directly to code execution sink. Enables remote code execution via prompt injection.',
    fix: 'Never pass raw LLM output to eval(). Use structured JSON parsing with strict schema validation.',
  },
  {
    rule: 'LLM_OUTPUT_TO_SQL_OR_SHELL',
    title: 'LLM Output Passed to SQL, Shell, or Template Sink',
    regex: /\b(?:cursor\.execute|conn\.execute|db\.query|os\.system|subprocess\.(?:run|Popen|call)|execSync|render_template_string|jinja2\.Template)\s*\([^)\n]{0,80}\b(?:completion\.choices|response\.output_text|llm_output|llmOutput|model_output|ai_response|message\.content)\b/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'LLM05:2025',
    description: 'Unvalidated LLM completion output flows directly into SQL execution, shell command execution, or dynamic template rendering.',
    fix: 'Validate LLM output with a strict JSON schema/allowlist and pass parameters via bound queries or arg arrays without shell=True.',
  },
  {
    rule: 'LLM_SYSTEM_PROMPT_CLIENT',
    title: 'System Prompt Defined in Client-Side Code',
    regex: /(?:const|let|var)\s+systemPrompt\s*=\s*['"][^'"]{10,}['"]/gi,
    severity: 'high',
    cwe: 'CWE-200',
    owasp: 'LLM07:2025',
    description: 'System prompt stored directly in client-side source code, allowing extraction and bypass.',
    fix: 'Move system prompts to secure backend server-side environment variables or protected storage.',
  },
  {
    rule: 'LLM_SYSTEM_PROMPT_SECRET',
    title: 'Secret or Credential Embedded in LLM System Prompt',
    regex: /(?:system_prompt|systemPrompt|role\s*[:=]\s*["']system["'])[^\n]{0,180}(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|(?:api_key|secret|password|token)\s*[:=]\s*["'][A-Za-z0-9_.-]{10,}["'])/gi,
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'LLM07:2025',
    description: 'Hardcoded secret or credential placed inside system prompt instructions, exposing it to prompt-leakage attacks.',
    fix: 'Remove all credentials and internal secrets from prompts; inject secrets only in privileged server-side tool execution.',
  },
  {
    rule: 'LLM_UNVALIDATED_PROMPT_CONCAT',
    title: 'Unvalidated User Input in Prompt Concatenation',
    regex: /(?:messages|prompt)\s*:\s*`[^`]*\$\{\s*(?:req\.|request\.|userInput|userQuery)[^}]*\}/gi,
    severity: 'high',
    cwe: 'CWE-77',
    owasp: 'LLM01:2025',
    description: 'Direct concatenation of untrusted input into LLM prompt without delimiter boundaries or sanitization.',
    fix: 'Use system/user role separation or wrap user input in distinct XML tags (<user_query>...</user_query>).',
  },
  {
    rule: 'LLM_UNVALIDATED_PROMPT_PYTHON',
    title: 'Python Prompt String Built via Unvalidated Interpolation',
    regex: /(?:messages|prompt|system_prompt|user_prompt|content)\s*[:=]\s*(?:f["'][^"'\n]{0,160}\{(?:request\.|user_input|user_query|user_prompt|query\b|question\b|doc_text|context\b)[^}\n]*\}|["'][^"'\n]{0,120}["']\s*\.format\([^)\n]*\b(?:request\.|user_input|user_query|query|question|context)\b)/g,
    severity: 'high',
    cwe: 'CWE-77',
    owasp: 'LLM01:2025',
    description: 'Python prompt or message content interpolates unvalidated user or retrieval input via f-string or .format().',
    fix: 'Separate system instructions from user-role messages and enforce prompt-injection guardrails plus delimited data boundaries.',
  },
  {
    // STD-01: Python `+` concatenation and `%`-formatting of untrusted input into prompt text.
    rule: 'LLM_UNVALIDATED_PROMPT_PYTHON_CONCAT',
    title: 'Python Prompt Built via String Concatenation or % Formatting With User Input',
    regex: /(?:\b(?:messages|prompt|system_prompt|user_prompt|content)\s*[:=][^\n;]{0,60}|\.(?:invoke|ainvoke|create|predict)\s*\([^)\n]{0,60})["'][^"'\n]{0,160}["'][^\n;]{0,80}(?:\+|%)\s*\(?\s*(?:str\s*\(\s*)?(?:request\.|user_input|user_query|user_prompt|query\b|question\b|context\b|doc_text\b)/g,
    severity: 'high',
    cwe: 'CWE-77',
    owasp: 'LLM01:2025',
    description: 'Python prompt text is built by concatenating or %-formatting unvalidated user/retrieval input, without role or delimiter separation (OWASP LLM01).',
    fix: 'Pass user content as a separate user-role message with delimited boundaries; never splice it into instruction text.',
  },
  {
    // STD-01: JS/TS `+` concatenation and .concat() of untrusted input into prompt text.
    rule: 'LLM_UNVALIDATED_PROMPT_CONCAT_JS',
    title: 'JS Prompt Built via Concatenation With User Input',
    regex: /(?:messages|prompt|content|input)\s*[:=][^\n;]{0,180}(?:\+\s*(?:req\.|request\.|userInput|userQuery|user_input|user_query)|\.concat\s*\([^)\n]{0,120}(?:req\.|request\.|userInput|userQuery))/gi,
    severity: 'high',
    cwe: 'CWE-77',
    owasp: 'LLM01:2025',
    description: 'JS/TS prompt text is built by concatenating untrusted request input directly into LLM message content (OWASP LLM01).',
    fix: 'Use system/user role separation and wrap user input in distinct delimited boundaries (<user_query>...</user_query>).',
  },
];

// METH-04: comment lines are prose describing the risk, not code — enable
// BaseAgent's opt-in comment lane for every static pattern in this table.
for (const p of STATIC_PATTERNS) p.skipComments = true;

// OpenAI/Anthropic/Google SDK calls plus LangChain/LlamaIndex/LiteLLM invocation
// styles and Transformers pipelines (STD-01 covers all major SDK surfaces).
const INFERENCE_CALL_RE = /\b(?:chat\.completions\.create|completions\.create|messages\.create|generate_content|generateContent|responses\.create|litellm\.completion|pipeline)\s*\(|\b(?:llm|chat_model|chatModel|agent|chain|query_engine|retriever)\.(?:invoke|ainvoke|query|aquery|predict|acall)\s*\(/;
const AGENT_LOOP_RE = /\b(?:AgentExecutor|create_react_agent|create_openai_tools_agent)\s*\(/;
// LLM10 needs BOTH a token bound and a timeout bound — either alone still
// leaves runaway cost or hung workers possible (STD-04).
const TOKEN_BOUND_RE = /\b(?:max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens)\b/;
const TIMEOUT_BOUND_RE = /\b(?:timeout|request_timeout|timeout_ms|requestTimeout)\b/;
const LOOP_BOUND_RE = /\b(?:max_iterations|max_execution_time|recursion_limit|early_stopping_method)\b/;
// Bare words like "sanitize"/"guardrail" anywhere in a file do not prove output
// enforcement; require actual schema/guardrail-library signals (STD-04).
const STRUCTURED_OUTPUT_RE = /\b(?:response_format|response_model|json_schema|zod|pydantic|BaseModel|validate_output|nemo|llamaguard|guardrails|outlines|instructor)\b/i;
const RETRIEVAL_RE = /\b(?:similarity_search|as_retriever|VectorStoreRetriever|query_engine|semantic_search|hybrid_search)\b|\.retrieve\s*\(/;
const GROUNDING_RE = /\b(?:citations?|grounded|grounding|score_threshold|confidence_threshold|relevance_threshold)\b|\bcite\s*\(/i;

function isInternalOrTestPath(filePath) {
  return /(?:__tests__|[\\/]tests?[\\/]|\.(?:test|spec)\.|[\\/]core[\\/]ast[\\/]|[\\/]agents[\\/]|[\\/]data[\\/])/i.test(filePath);
}

function collectCallWindow(lines, startIdx, maxLines = 18) {
  const parts = [];
  let depth = 0;
  let opened = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + maxLines); i++) {
    const ln = lines[i];
    parts.push(ln);
    for (const ch of ln) {
      if (ch === '(') { depth++; opened = true; }
      else if (ch === ')') depth = Math.max(0, depth - 1);
    }
    if (opened && depth === 0) break;
  }
  return parts.join('\n');
}

export class LLMIntegrationScanner extends BaseAgent {
  constructor() {
    super('LLMIntegrationScanner', 'Audit LLM/GenAI integration code for prompt injection, system prompt leakage, unsafe output handling, and missing bounds', 'llm');
  }

  async analyze(context) {
    const { files = [] } = context;
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.rb', '.go', '.java'].includes(ext);
    });

    // ENG-01: where a sink line is DataflowAnalyzer-proven safe (constant/
    // sanitized argument), the static LLM-output-to-sink rules are false
    // positives there (±1 line, mirroring InjectionTester).
    const LLM_SUPPRESSIBLE = new Set(['LLM_OUTPUT_TO_EVAL', 'LLM_OUTPUT_TO_SQL_OR_SHELL']);
    const { safeLinesByFile } = DataflowAnalyzer.analyzeFiles(codeFiles);

    let findings = [];
    for (const file of codeFiles) {
      const safeLines = safeLinesByFile.get(file);
      const staticFindings = this.scanFileWithPatterns(file, STATIC_PATTERNS).filter(f => {
        if (safeLines && LLM_SUPPRESSIBLE.has(f.rule)
          && (safeLines.has(f.line) || safeLines.has(f.line - 1) || safeLines.has(f.line + 1))) {
          return false;
        }
        return true;
      });
      findings = findings.concat(staticFindings);

      if (isInternalOrTestPath(file)) continue;
      const content = this.readFile(file);
      if (!content) continue;

      const lines = content.split(/\r?\n/);
      const mask = ruleTableLineMask(lines);
      const clientCtor = content.match(/\b(?:OpenAI|AsyncOpenAI|Anthropic|AsyncAnthropic|ChatOpenAI|GenerativeModel)\s*\((?:[^()]|\([^()]*\))*\)/s)?.[0] || '';
      const clientHasTokenBound = TOKEN_BOUND_RE.test(clientCtor);
      const clientHasTimeoutBound = TIMEOUT_BOUND_RE.test(clientCtor);

      // STD-01 scope-resolved prompt flow: identifier→parameter resolution via
      // ScopeTree (catches renamed params like `q`/`payload` that name-based
      // regexes miss), as a complement to the static patterns above.
      try {
        const { ast } = ASTParser.parse(content, file);
        const scopeTree = ScopeTree.build(ast, content);
        const extLower = path.extname(file).toLowerCase();
        const checkPromptAssign = (targetName, initText, lineNo) => {
          if (!targetName || !initText || typeof initText !== 'string') return;
          if (!/prompt|message|instruction/i.test(targetName)) return;
          if (/\b(?:sanitize|escape|bleach|DOMPurify)\b/i.test(initText)) return;
          const idents = initText.match(/[A-Za-z_$][\w$]*/g) || [];
          let fromParam = false;
          for (const id of idents) {
            try { if (scopeTree.isVariableUserInput(id, lineNo)) { fromParam = true; break; } } catch { /* best-effort */ }
          }
          const fromSource = /\breq\.|\brequest\.|\binput\s*\(|\buserInput\b|\buser_input\b|\buserQuery\b|\buser_query\b/.test(initText);
          if (!fromParam && !fromSource) return;
          const targetLine = lines[lineNo - 1] || '';
          if (this.isSuppressed(targetLine) || (mask && mask.has(lineNo - 1))) return;
          findings.push(createFinding({
            file,
            line: lineNo,
            column: 1,
            severity: 'high',
            category: 'llm',
            rule: extLower === '.py' ? 'LLM_UNVALIDATED_PROMPT_PYTHON' : 'LLM_UNVALIDATED_PROMPT_CONCAT',
            title: 'Prompt Built From Parameter-Resolved User Input (Scope-Tracked)',
            description: `Assignment to "${targetName}" interpolates a function-parameter/request-derived value resolved through lexical scope (not just a known variable name), without delimiter or role separation (OWASP LLM01).`,
            matched: initText.trim().slice(0, 120),
            confidence: 'high',
            cwe: 'CWE-77',
            owasp: 'LLM01:2025',
            fix: 'Separate system instructions from user-role messages and wrap user input in delimited boundaries (<user_query>...</user_query>).',
            codeContext: lines.slice(Math.max(0, lineNo - 3), lineNo + 2).join('\n'),
          }));
        };
        // ENG-02: generic recursive walk — nested function/method/arrow
        // bodies, class members, and call arguments are all traversed, not
        // just top-level `node.body` statement lists. Assignments buried in
        // a route-handler helper or a call argument therefore still resolve
        // through ScopeTree. Cycle-safe via a visited set.
        const seenNodes = new Set();
        const visitNodes = (value) => {
          if (!value || typeof value !== 'object' || seenNodes.has(value)) return;
          seenNodes.add(value);
          if (Array.isArray(value)) {
            for (const item of value) visitNodes(item);
            return;
          }
          const node = value;
          if (node.type === 'VariableDeclaration' && Array.isArray(node.declarations)) {
            for (const decl of node.declarations) checkPromptAssign(decl.name, decl.init, decl.line || node.line);
          } else if (node.type === 'AssignmentExpression') {
            checkPromptAssign(node.target, node.value, node.line);
          }
          for (const child of Object.values(node)) visitNodes(child);
        };
        visitNodes(ast?.body);
      } catch { /* parser is best-effort; static patterns above still apply */ }

      let firstInferenceLine = null;
      let firstInferenceCode = '';

      for (let i = 0; i < lines.length; i++) {
        if (mask && mask.has(i)) continue;
        const line = lines[i];
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;

        // STD-04: unbounded retry/spend loop around an inference call —
        // while(true) with an LLM call inside and no break/attempt cap/
        // deadline in the loop window burns tokens until killed.
        if (/^\s*(?:while\s*\(\s*true\s*\)|while\s+True\b)/.test(line) && !this.isSuppressed(line)) {
          const loopWindow = lines.slice(i, i + 18).join('\n');
          // NOTE: a per-call timeout does NOT bound the loop — only a break,
          // attempt cap, or deadline in the window does.
          if (INFERENCE_CALL_RE.test(loopWindow) && !/\b(?:break|max_attempts|max_retries|attempt\s*>=|deadline)\b/.test(loopWindow)) {
            findings.push(createFinding({
              file,
              line: i + 1,
              column: 1,
              severity: 'medium',
              category: 'llm',
              rule: 'LLM_UNBOUNDED_RETRY_LOOP',
              title: 'Unbounded Retry Loop Around LLM Inference Call',
              description: 'An infinite while(true) loop contains an LLM inference call with no break, attempt cap, or deadline in the loop body — a failure mode that converts transient errors into unbounded token spend (OWASP LLM10).',
              matched: trimmed.slice(0, 120),
              confidence: 'medium',
              cwe: 'CWE-400',
              owasp: 'LLM10:2025',
              fix: 'Bound the loop with max attempts and a deadline/timeout, and treat exhausted retries as a terminal error.',
              codeContext: lines.slice(Math.max(0, i - 2), i + 4).join('\n'),
            }));
          }
        }

        if (INFERENCE_CALL_RE.test(line)) {
          if (firstInferenceLine === null) {
            firstInferenceLine = i + 1;
            firstInferenceCode = trimmed;
          }
          if (!this.isSuppressed(line)) {
            const callWin = collectCallWindow(lines, i);
            const missingBounds = [];
            if (!TOKEN_BOUND_RE.test(callWin) && !clientHasTokenBound) missingBounds.push('max_tokens/max_output_tokens');
            if (!TIMEOUT_BOUND_RE.test(callWin) && !clientHasTimeoutBound) missingBounds.push('request timeout');
            if (missingBounds.length > 0) {
              findings.push(createFinding({
                file,
                line: i + 1,
                column: 1,
                severity: 'medium',
                category: 'llm',
                rule: 'LLM_UNBOUNDED_CONSUMPTION',
                title: 'Unbounded LLM Inference Call (Missing max_tokens & timeout)',
                description: `LLM SDK inference call lacks ${missingBounds.join(' and ')}, exposing the service to token-budget exhaustion and/or hung workers (OWASP LLM10).`,
                matched: trimmed.slice(0, 120),
                confidence: 'high',
                cwe: 'CWE-400',
                owasp: 'LLM10:2025',
                fix: 'Set explicit max_tokens / max_output_tokens and timeout bounds on every LLM SDK inference call or client configuration.',
                codeContext: lines.slice(Math.max(0, i - 2), i + 4).join('\n'),
              }));
            }
          }
        } else if (AGENT_LOOP_RE.test(line)) {
          if (!this.isSuppressed(line)) {
            const callWin = collectCallWindow(lines, i);
            if (!LOOP_BOUND_RE.test(callWin)) {
              findings.push(createFinding({
                file,
                line: i + 1,
                column: 1,
                severity: 'medium',
                category: 'llm',
                rule: 'LLM_UNBOUNDED_CONSUMPTION',
                title: 'Unbounded Agent Loop (Missing max_iterations / recursion_limit)',
                description: 'Autonomous agent loop constructed without max_iterations, max_execution_time, or recursion_limit, risking runaway tool loops and cost amplification (OWASP LLM10).',
                matched: trimmed.slice(0, 120),
                confidence: 'high',
                cwe: 'CWE-400',
                owasp: 'LLM10:2025',
                fix: 'Pass explicit max_iterations, max_execution_time, and recursion_limit bounds to every agent executor.',
                codeContext: lines.slice(Math.max(0, i - 2), i + 4).join('\n'),
              }));
            }
          }
        }
      }

      if (firstInferenceLine !== null && !this.isSuppressed(lines[firstInferenceLine - 1])) {
        const hasDynamicInput = /\b(?:request\.|req\.|user_input|userInput|user_query|userQuery|prompt|query)\b/.test(content);
        if (hasDynamicInput) {
          // Windowed around the inference site: an unused guardrail import in
          // an unrelated corner of the file does not protect this call.
          const guardWindow = lines.slice(Math.max(0, firstInferenceLine - 26), firstInferenceLine + 25).join('\n');
          const guard = GuardrailDetector.detect(guardWindow);
          if (!guard.hasGuardrails && !STRUCTURED_OUTPUT_RE.test(content)) {
            findings.push(createFinding({
              file,
              line: firstInferenceLine,
              column: 1,
              severity: 'medium',
              category: 'llm',
              rule: 'LLM_MISSING_OUTPUT_GUARDRAIL',
              title: 'LLM Inference Pipeline Lacks Guardrails or Output Schema Enforcement',
              description: 'LLM inference handles dynamic input without NeMo/LlamaGuard/Guardrails moderation or structured JSON schema validation (OWASP LLM01/LLM09).',
              matched: firstInferenceCode.slice(0, 120),
              confidence: 'medium',
              cwe: 'CWE-20',
              owasp: 'LLM01:2025',
              fix: 'Wrap LLM input/output with structured schemas (Pydantic/Zod/response_format) and safety guardrails.',
              codeContext: lines.slice(Math.max(0, firstInferenceLine - 3), firstInferenceLine + 3).join('\n'),
            }));
          }
        }

        // STD-04 / LLM09: retrieval-grounded answers with no citation,
        // confidence/relevance threshold, or grounding mechanism anywhere in
        // the module present model output as unqualified fact.
        if (RETRIEVAL_RE.test(content) && !GROUNDING_RE.test(content)) {
          findings.push(createFinding({
            file,
            line: firstInferenceLine,
            column: 1,
            severity: 'medium',
            category: 'llm',
            rule: 'LLM_MISSING_GROUNDING',
            title: 'Retrieval-Grounded LLM Answer Lacks Citations or Confidence Thresholds',
            description: 'Module retrieves context and calls an LLM but shows no citation binding, relevance/confidence threshold, or grounding check, so unsupported or hallucinated claims can be presented as fact (OWASP LLM09).',
            matched: firstInferenceCode.slice(0, 120),
            confidence: 'medium',
            cwe: 'CWE-20',
            owasp: 'LLM09:2025',
            fix: 'Bind answers to retrieved sources with citations, enforce score/confidence thresholds, and fall back deterministically when retrieval is weak.',
            codeContext: lines.slice(Math.max(0, firstInferenceLine - 3), firstInferenceLine + 3).join('\n'),
          }));
        }
      }
    }
    return findings;
  }
}


export default LLMIntegrationScanner;
