/**
 * Opt-in LLM Whole-File Architectural Reviewer (`--review`)
 * ============================================================
 *
 * Reviews high-value AI orchestration, RAG, MCP, and authorization modules
 * using the configured LLM provider to catch multi-step logic flaws that
 * local regex and AST taint analysis alone cannot see (e.g., cross-file
 * tenant isolation gaps, prompt privilege escalation, broken BOLA/authz).
 *
 * Strictly opt-in (`--review`), skipped automatically when `--no-ai` is set
 * or no LLM provider is configured, and never uploads `.env`/secret files.
 */

import fs from 'fs';
import path from 'path';
import { createFinding, readFileCapped } from './base-agent.js';

const CODE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rb']);
const SKIP_REVIEW_PATH = /(?:node_modules|\.git|__tests__|tests?[\\/]|fixtures?[\\/]|benchmarks?[\\/]|_bench|\.(?:test|spec|min|bundle)\.|(?:^|[\\/])(?:agents|core[\\/]ast|data)[\\/])/i;
const SKIP_SECRET_FILE = /(?:\.env|secret|credential|private.?key|id_rsa|lock\.json)/i;

const AI_ARCH_SIGNAL_RE = /\b(?:openai|anthropic|langchain|langgraph|llamaindex|mcp|fastmcp|chromadb|qdrant|pinecone|weaviate|milvus|pgvector|from_pretrained|torch\.load|similarity_search|system_prompt|systemPrompt|AgentExecutor|chat\.completions|messages\.create|generate_content)\b/i;
const AUTHZ_SIGNAL_RE = /\b(?:authorize|auth_middleware|require_auth|verify_jwt|jwt\.|rbac|tenant_id|permission|policy|guard|is_admin|role\s*==)\b/i;

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);

const REVIEW_SYSTEM_PROMPT = [
  'You are an application & AI security architect performing focused code review.',
  'Identify ONLY concrete, verifiable security or AI/LLM/RAG/MCP/authz logic vulnerabilities visible in the supplied code.',
  'Focus on issues regex/AST cannot easily see: missing tenant/ACL isolation in RAG, multi-step indirect prompt injection, unauthenticated AI/MCP tool routes, broken object/role authorization, unsafe agent tool privilege escalation.',
  'Do NOT report style issues, missing comments, or speculative issues without evidence in the snippet.',
  'Return strictly a JSON array of objects with keys:',
  '  file (string relative path as given), line (number), severity ("critical"|"high"|"medium"|"low"),',
  '  cwe (string like "CWE-284"), owasp (string like "LLM08:2025" or "ASI02"),',
  '  title (short string), description (concise technical explanation), fix (actionable remediation).',
  'If no concrete architectural flaw is present, return [].',
].join('\n');

/**
 * Rank and select up to `maxFiles` high-value AI/authz source files for whole-file LLM review.
 */
export function selectReviewCandidates(files = [], rootPath = process.cwd(), maxFiles = 6) {
  const scored = [];
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    if (!CODE_EXTS.has(ext)) continue;
    const rel = path.relative(rootPath, file).replace(/\\/g, '/');
    if (SKIP_REVIEW_PATH.test(rel) || SKIP_SECRET_FILE.test(rel)) continue;

    let stat;
    try { stat = fs.statSync(file); } catch { continue; }
    if (!stat.isFile() || stat.size < 80 || stat.size > 40000) continue;

    const content = readFileCapped(file);
    if (!content) continue;

    let score = 0;
    if (AI_ARCH_SIGNAL_RE.test(content)) score += 3;
    if (AUTHZ_SIGNAL_RE.test(content)) score += 2;
    if (/(?:rag|retriev|ingest|agent|mcp|server|router|routes|chat|inference|auth)/i.test(rel)) score += 2;
    if (score < 2) continue;

    scored.push({ file, rel, content, score });
  }

  scored.sort((a, b) => b.score - a.score || a.rel.localeCompare(b.rel));
  return scored.slice(0, Math.max(1, maxFiles));
}

/**
 * Redact credential-shaped values from a snippet before it leaves the
 * machine for LLM review. Targeted key shapes only — ordinary string
 * literals (model names, prompts) are preserved for review quality.
 */
export function redactReviewText(text) {
  return String(text || '')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]')
    // Unterminated key block (snippet truncated before END) — redact to end.
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*$/g, '[REDACTED PRIVATE KEY]')
    .replace(/((?:["']?(?:api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|token|credential)["']?\s*[:=]\s*["'`]))[^\n"'`]{4,}(["'`])/gi, '$1[REDACTED]$2')
    .replace(/\bBearer\s+[A-Za-z0-9._-]{8,}/gi, 'Bearer [REDACTED]')
    .replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b/g, '[REDACTED]')
    .replace(/\bxox[bpars]-[A-Za-z0-9-]{8,}\b/g, '[REDACTED]')
    .replace(/\bAIza[0-9A-Za-z_-]{10,}\b/g, '[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED]');
}

function parseReviewJson(rawText) {
  if (!rawText || typeof rawText !== 'string') return [];
  const cleaned = rawText.replace(/```(?:json)?\s*/gi, '').replace(/```/g, '').trim();
  const start = cleaned.indexOf('[');
  const end = cleaned.lastIndexOf(']');
  if (start === -1 || end === -1 || end <= start) return [];
  try {
    const parsed = JSON.parse(cleaned.slice(start, end + 1));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * Execute opt-in LLM whole-file review over top AI/authz modules.
 *
 * @param {object} params
 * @param {string[]} params.files
 * @param {string} params.rootPath
 * @param {object|null} params.provider
 * @param {number} [params.maxFiles=6]
 * @param {number|null} [params.budgetCents=null] — estimated-spend cap; batches
 *   that would exceed it are skipped and reported in stats (never silently dropped)
 * @returns {Promise<{ findings: object[], stats: object }>}
 */
export async function runWholeFileReview({ files = [], rootPath = process.cwd(), provider = null, maxFiles = 6, budgetCents = null } = {}) {
  if (!provider) {
    return {
      findings: [],
      stats: { ran: false, provider: null, filesReviewed: 0, findingsAdded: 0, reason: 'no LLM provider configured' },
    };
  }

  const candidates = selectReviewCandidates(files, rootPath, maxFiles);
  if (candidates.length === 0) {
    return {
      findings: [],
      stats: { ran: true, provider: provider.name || 'llm', filesReviewed: 0, findingsAdded: 0, reason: 'no eligible AI/authz files' },
    };
  }

  const findings = [];
  let filesReviewed = 0;
  let errors = 0;
  let skippedBatches = 0;
  let estimatedSpendCents = 0;
  const BATCH_FILES = 3;
  // Blended estimate: $2.00 per 1M tokens (same basis as swarm budgeting).
  const estimateBatchCents = (promptText) => Math.ceil((((promptText.length + 1200) / 4) / 1_000_000) * 200);

  for (let i = 0; i < candidates.length; i += BATCH_FILES) {
    const batch = candidates.slice(i, i + BATCH_FILES);
    const sections = batch.map(item => {
      const snippet = redactReviewText(item.content.split(/\r?\n/).slice(0, 220).join('\n').slice(0, 8500));
      return `=== FILE: ${item.rel} ===\n${snippet}`;
    });
    const prompt = `Review these ${batch.length} module(s) for concrete AI/LLM/RAG/MCP/authz security flaws. Return a JSON array only.\n\n${sections.join('\n\n')}`;

    if (budgetCents !== null && budgetCents !== undefined) {
      const est = estimateBatchCents(prompt);
      if (estimatedSpendCents + est > budgetCents) {
        skippedBatches++;
        continue;
      }
      estimatedSpendCents += est;
    }

    try {
      const raw = await provider.complete(REVIEW_SYSTEM_PROMPT, prompt, { maxTokens: 1600 });
      filesReviewed += batch.length;
      const items = parseReviewJson(raw);
      for (const item of items) {
        if (!item || !item.title || !item.description) continue;
        const match = batch.find(b => b.rel === item.file || path.basename(b.rel) === path.basename(String(item.file || ''))) || batch[0];
        const sev = VALID_SEVERITIES.has(String(item.severity || '').toLowerCase())
          ? String(item.severity).toLowerCase()
          : 'medium';
        const reviewFinding = createFinding({
          file: match.file,
          line: Math.max(1, Number(item.line) || 1),
          column: 1,
          severity: sev,
          category: 'llm',
          rule: 'AI_ARCH_REVIEW_FINDING',
          title: `[LLM Review] ${String(item.title).slice(0, 120)}`,
          description: String(item.description).slice(0, 600),
          matched: `whole-file review: ${match.rel}`,
          confidence: 'medium',
          evidenceTier: 'advisory',
          cwe: item.cwe || 'CWE-284',
          owasp: item.owasp || 'LLM08:2025',
          fix: item.fix ? String(item.fix).slice(0, 400) : 'Harden authorization, tenant isolation, and AI boundaries in this module.',
        });
        reviewFinding.source = 'LLM Whole-File Review';
        findings.push(reviewFinding);
      }
    } catch {
      errors++;
    }
  }

  return {
    findings,
    stats: {
      ran: true,
      provider: provider.name || 'llm',
      filesReviewed,
      findingsAdded: findings.length,
      ...(budgetCents !== null && budgetCents !== undefined ? { budgetCents, estimatedSpendCents, skippedBatches, budgetExceeded: skippedBatches > 0 } : {}),
      ...(errors > 0 ? { errors } : {}),
    },
  };
}

export default { selectReviewCandidates, runWholeFileReview, redactReviewText };
