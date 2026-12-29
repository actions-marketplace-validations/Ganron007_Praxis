/**
 * Shared AI/LLM/ML finding-context helper for standards mappers.
 * Keeps generic non-AI web findings (e.g. plain Express headers or generic
 * web-app routes) from inflating AI standards counts unless the finding
 * actually sits in an AI/LLM/ML/RAG/MCP/agent context.
 */

const AI_CONTEXT_RE = /(?:^|[/_.\-\s])(?:llm|ai|ml|mcp|rag|agent|agentic|prompt|model|safetensor|pickle|torch|huggingface|openai|anthropic|langchain|llamaindex|chromadb|qdrant|pinecone|weaviate|milvus|pgvector|litellm|vllm|ollama|embedding|vector|chatbot|inference|system.?prompt|guardrail)(?:$|[/_.\-\s])/i;

const AI_CATEGORIES = new Set([
  'llm',
  'agentic',
  // Canonical alias categories legalized in base-agent.js CATEGORY_ALIASES
  // (METH-01): findings carrying the raw alias must still count as AI
  // context before ScoringEngine resolves them to 'llm'.
  'agentic-security',
  'memory-poisoning',
  'agent-config',
  'mcp',
  'rag',
  'ml',
  'ai',
  // NOTE: 'history'/'git-history' are deliberately NOT AI categories — a
  // secret found in git history is only AI-relevant when its rule, title,
  // path, or description carries an LLM/model/prompt signal (ALIGN-02).
]);

export function isAiContextFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  const cat = String(finding.category || '').toLowerCase();
  if (AI_CATEGORIES.has(cat)) return true;

  const owasp = String(finding.owasp || '').toUpperCase();
  if (/^(?:ASI|LLM|ML)[-\d]/.test(owasp)) return true;

  const haystack = `${finding.rule || ''} ${finding.title || ''} ${finding.file || ''} ${finding.description || ''}`;
  return AI_CONTEXT_RE.test(haystack);
}

export default isAiContextFinding;
