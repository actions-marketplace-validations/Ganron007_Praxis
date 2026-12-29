/**
 * OWASP Top 10 for LLM Applications (2025).
 * https://genai.owasp.org/llm-top-10/
 */

export const name = 'owasp-llm';
export const version = '2025';
export const title = 'OWASP Top 10 for LLM Applications';
export const description = 'Most critical security risks for applications using large language models.';
export const url = 'https://genai.owasp.org/llm-top-10/';

export const controls = [
  { id: 'LLM01', title: 'Prompt Injection',                  description: 'User or indirect input manipulates LLM behavior, bypassing instructions.' },
  { id: 'LLM02', title: 'Sensitive Information Disclosure',  description: 'LLM reveals secrets, PII, or proprietary data via outputs.' },
  { id: 'LLM03', title: 'Supply Chain',                      description: 'Compromised models, datasets, plugins, or upstream packages.' },
  { id: 'LLM04', title: 'Data and Model Poisoning',          description: 'Tampered training, fine-tuning, or retrieval data biases the model.' },
  { id: 'LLM05', title: 'Improper Output Handling',          description: 'Downstream systems trust LLM output without validation/escaping.' },
  { id: 'LLM06', title: 'Excessive Agency',                  description: 'LLM granted excessive autonomy, permissions, or tool scope.' },
  { id: 'LLM07', title: 'System Prompt Leakage',             description: 'System prompts containing secrets or rules are exposed.' },
  { id: 'LLM08', title: 'Vector and Embedding Weaknesses',   description: 'RAG/vector stores leak data or accept poisoned embeddings.' },
  { id: 'LLM09', title: 'Misinformation',                    description: 'Confidently wrong outputs propagate as fact.' },
  { id: 'LLM10', title: 'Unbounded Consumption',             description: 'Resource exhaustion (cost, tokens, latency) via crafted prompts.' },
];

import { isAiContextFinding } from '../ai-context.js';

export function mapFinding(finding) {
  const ids = new Set();
  const cwe = finding.cwe || '';
  const owasp = String(finding.owasp || '').replace(/^(ASI)-(\d+)/i, '$1$2').toUpperCase();
  const cat = finding.category || '';
  const rule = (finding.rule || '').toLowerCase();
  const title = (finding.title || '').toLowerCase();
  const text = `${rule} ${title} ${(finding.description || '').toLowerCase()}`;
  const aiCtx = isAiContextFinding(finding);

  const llmCodeMatch = owasp.match(/\b(LLM(?:0[1-9]|10))\b/);
  if (llmCodeMatch) ids.add(llmCodeMatch[1]);

  if (owasp === 'ASI01' || /prompt.?inject|jailbreak|goal.?hijack|unvalidated.?prompt|missing.?output.?guardrail/.test(text)) ids.add('LLM01');
  // LLM02 requires AI context — a generic AWS key in a plain web app is a
  // secrets finding, not LLM sensitive-information disclosure (ALIGN-02).
  if (aiCtx && (cat === 'secrets' || cat === 'git-history' || cat === 'history' || cwe === 'CWE-200' || cwe === 'CWE-312' || cwe === 'CWE-522' || cwe === 'CWE-798')) ids.add('LLM02');
  if ((cat === 'supply-chain' && aiCtx) || (cat === 'deps' && aiCtx) || owasp === 'ASI04' || /unpinned.?(?:model|revision)|incomplete.?model.?card/.test(text)) ids.add('LLM03');
  // METH-03: keyword branches require AI context — generic "memory" in a
  // non-AI finding (e.g. a data-model field) must not tag LLM04 poisoning.
  if (owasp === 'ASI06' || (aiCtx && /poison|tamper|memory|unpinned.?dataset|trust_remote_code/.test(text))) ids.add('LLM04');
  // LLM05 is about *LLM output* handling: require AI context or an explicit
  // LLM/tool-output signal. Bare "unescaped"/"output handling" wording on a
  // generic CWE-79 finding (plain XSS in a non-AI app) must not tag LLM05.
  if (owasp === 'ASI05' || ((aiCtx || /llm.?output|llm_output_to|tool.?output/.test(text)) && (cwe === 'CWE-78' || cwe === 'CWE-79' || cwe === 'CWE-94' || cwe === 'CWE-116'))) ids.add('LLM05');
  if (owasp === 'ASI02' || owasp === 'ASI03' || (aiCtx && (cwe === 'CWE-269' || cwe === 'CWE-250'))) ids.add('LLM06');
  if (/system.?prompt|prompt.?leak/.test(text)) ids.add('LLM07');
  // METH-03: gated on AI context — "vectors" in a generic SSRF description
  // (SSRF_IMAGE_PROXY) must not tag LLM08 vector/embedding weaknesses.
  if ((aiCtx && /vector|embedding|rag\b|retrieval/.test(text)) || owasp === 'ASI06') ids.add('LLM08');
  if (owasp === 'ASI08' || owasp === 'ASI10' || /halluc|misinform|grounding|no.?output.?schema|missing.?output.?guardrail/.test(text)) ids.add('LLM09');
  // LLM10 requires AI token/cost/recursion/consumption signals — never plain Express API headers.
  // METH-03: the keyword branch is AI-context gated; explicit LLM10 owasp
  // tags above (llmCodeMatch) still map regardless.
  if (aiCtx && /max.?tokens|token.?budget|recursion.?limit|max.?iterations|unbounded.?consum|no.?cost.?limit|streaming.?timeout|eval.?harness.?broad.?egress|(?:llm|ai|chat|embed|inference|agent).*rate.?limit|rate.?limit.*(?:llm|ai|chat|embed|inference|agent)/.test(text)) ids.add('LLM10');

  return [...ids];
}
