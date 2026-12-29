/**
 * Shared taint vocabulary (ENG-01)
 * ===============================
 *
 * Single source/sanitizer vocabulary for the three engines that previously
 * diverged: DataflowAnalyzer (dataflow.js), TaintTracker (taint-tracker.js),
 * and VerifierAgent (verifier-agent.js). HTTP sources and AI-specific
 * sources (LLM output, RAG retrievals, MCP/tool results) are unified here so
 * "untrusted" means the same thing in every pass.
 *
 * Deliberately NOT a source: `process.env` / `getenv`. Environment values
 * are operator-controlled configuration, not attacker input; the old
 * verifier confirmed findings merely because env access appeared anywhere
 * in scope (even after the finding line). ENG-01 removes that.
 */

// NOTE: process.argv/sys.argv are deliberately NOT http sources here —
// argv is operator-supplied (like env vars), not remote attacker input;
// treating it as taint makes every CLI arg-parser's opts object "tainted"
// (self-scan FP). argv remains in UNTRUSTED_SOURCE_PATTERNS for
// TaintTracker/verifier param-style checks.
export const HTTP_SOURCE_RE = /\b(?:req\.(?:body|query|params|headers|cookies|file|files)|request\.(?:args|form|values|cookies|headers|json|data|GET|POST|files|params|query|query_string|body|get_json|get_data)|flask\.request\.(?:args|form|values|cookies|headers|json|data)|ctx\.(?:request|query|params|body)|event\.(?:body|queryStringParameters|headers)|searchParams\.get|formData\.(?:get|getAll))\b/;

export const AI_LLM_SOURCE_RE = /\b(?:completion\.choices|choices\[0\]\.message\.content|response\.output_text|message\.content|ai_response|llm_output|llmOutput|model_output|modelOutput)\b|\.(?:chat\.completions\.create|messages\.create|generate_content)\s*\(/;

export const AI_RAG_SOURCE_RE = /\b(?:page_content|pageContent|retrieved_docs|retrievedDocs|retrieved_chunks|retrievedChunks|retrieved_documents|similarity_search|similaritySearch|get_relevant_documents)\b|\.(?:similarity_search|similarity_search_with_score|as_retriever|asRetriever|retrieve)\s*\(/;

export const AI_TOOL_SOURCE_RE = /\b(?:tool_result|toolResult|tool_output|toolOutput|function_result|mcp_result|call_tool)\b/;

/** Every untrusted-source pattern (HTTP + AI), for scope/line tests. */
export const UNTRUSTED_SOURCE_PATTERNS = [
  /\breq\.(?:body|query|params|headers|file|files|cookies)\b/,
  /\brequest\.(?:body|query|query_string|params|args|form|json|data|values|GET|POST|headers|files|get_json|get_data)\b/,
  /\bflask\.request\.(?:args|form|values|cookies|headers|json|data)\b/,
  /\bctx\.(?:request|query|params|body)\b/,
  /\bevent\.(?:body|queryStringParameters|headers)\b/,
  /\bsearchParams\.get\s*\(/,
  /\bformData\.(?:get|getAll)\s*\(/,
  /\bprocess\.argv\b/,
  /\bsys\.argv\b/,
  /\binput\s*\(/,
  /\b(?:userInput|user_input|userPayload|user_payload|userQuery|user_query|userPrompt|user_prompt|userMessage|user_message|rawInput|raw_input)\b/i,
  // AI/LLM/RAG/tool untrusted sources (LLM01 / LLM05 / LLM08)
  /\b(?:completion\.choices|choices\[0\]\.message\.content|response\.output_text|message\.content|ai_response|llm_output|llmOutput|model_output|modelOutput)\b/,
  /\b(?:retrieved_chunks|retrievedChunks|retrieved_docs|retrievedDocs|retrieved_documents|tool_result|toolResult|tool_output|toolOutput|page_content|pageContent)\b/,
  /\.(?:similarity_search|similarity_search_with_score|similaritySearch|as_retriever|asRetriever|retrieve|get_relevant_documents)\s*\(/,
  /\.(?:chat\.completions\.create|messages\.create|generate_content)\s*\(/,
];

/** Named sanitizers: a call matching `regex` neutralizes taint of its argument. */
export const SANITIZER_PATTERNS = [
  { name: 'parseInt/parseFloat/Number', regex: /\b(?:parseInt|parseFloat|Number|int|float)\s*\(/ },
  { name: 'DOMPurify', regex: /\bDOMPurify\.sanitize\s*\(/ },
  { name: 'sanitizeHtml', regex: /\bsanitize(?:Html)?\s*\(/i },
  { name: 'validator.escape', regex: /\bvalidator\.escape\s*\(/ },
  { name: 'html.escape', regex: /\bhtml\.escape\s*\(/ },
  { name: 'markupsafe/cgi escape', regex: /\b(?:markupsafe\.escape|cgi\.escape|escape_html|escape_for_html)\s*\(/ },
  { name: 'encodeURIComponent/quote', regex: /\b(?:encodeURIComponent|urllib\.parse\.quote(?:_plus)?)\s*\(/ },
  { name: 'quote-escape replace', regex: /\.replace\s*\(\s*(?:['"]\\?['"]|\/['"]\/[a-z]*)[^)]*,\s*['"]&(?:apos|quot|#39|#34);/ },
  { name: 'shlex.quote', regex: /\bshlex\.quote\s*\(/ },
  { name: 'ldap.escape_filter_chars', regex: /\bldap\.filter\.escape_filter_chars\s*\(/ },
  { name: 'os.path.basename', regex: /\bos\.path\.basename\s*\(/ },
  { name: 'defusedxml', regex: /\bdefusedxml\b/ },
  { name: 'schema.safeParse/Zod', regex: /\b(?:schema\.safeParse|safeParse|schema\.parse|zod|yup|ajv)\b/i },
  { name: 'parameterized/prepared', regex: /(?:\$\d+|(?:VALUES|WHERE|SET|SELECT|UPDATE|DELETE|INSERT)\b[^?\n:]*\?(?![.:])|Prisma\.sql|prepared|bindValue|bindParam)/i },
];

/** Combined sanitizer-call regex (call forms only) for DataflowAnalyzer. */
export const SANITIZER_CALL_RE = /\b(?:html\.escape|markupsafe\.escape|cgi\.escape|escape_html|escape_for_html|DOMPurify\.sanitize|validator\.escape|shlex\.quote|urllib\.parse\.quote(?:_plus)?|encodeURIComponent|ldap\.filter\.escape_filter_chars|os\.path\.basename|parseInt|parseFloat|Number|int|float|defusedxml|sanitizeHtml|bleach\.clean)\s*\(|\.replace\s*\(\s*(?:['"]\\?['"]|\/['"]\/[a-z]*)[^)]*,\s*['"]&(?:apos|quot|#39|#34);/;

/**
 * Classify the untrusted source kind present in `text`, or null.
 * Order matters only for the label; any match means untrusted.
 */
export function untrustedSourceKind(text) {
  const s = String(text || '');
  if (HTTP_SOURCE_RE.test(s)) return 'http';
  if (AI_RAG_SOURCE_RE.test(s)) return 'rag';
  if (AI_TOOL_SOURCE_RE.test(s)) return 'tool';
  if (AI_LLM_SOURCE_RE.test(s)) return 'llm';
  if (UNTRUSTED_SOURCE_PATTERNS.some(re => re.test(s))) return 'http';
  return null;
}

export function hasUntrustedSource(text) {
  return untrustedSourceKind(text) !== null;
}

/** First sanitizer matching `text`, or null. */
export function findSanitizer(text) {
  const s = String(text || '');
  return SANITIZER_PATTERNS.find(x => x.regex.test(s)) || null;
}

export function isSanitizerCall(text) {
  return SANITIZER_CALL_RE.test(String(text || ''));
}
