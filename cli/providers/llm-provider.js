/**
 * Multi-LLM Provider
 * ===================
 *
 * Abstraction layer for LLM providers.
 * Supports: Anthropic (Claude), OpenAI, Google (Gemini), Ollama (local),
 *           and any OpenAI-compatible endpoint (Groq, Together AI, Mistral API,
 *           LM Studio, Azure OpenAI, AWS Bedrock via proxy, etc.).
 *
 * USAGE:
 *   const provider = createProvider('anthropic', apiKey);
 *   const provider = createProvider('groq', apiKey);
 *   const provider = createProvider('openai', apiKey, { baseUrl: 'https://custom/v1/chat/completions' });
 *   const result = await provider.classify(findings, context);
 */

import fs from 'fs';
import path from 'path';
import { redactFinding } from '../core/output/redact.js';
import { getEnvSource } from '../core/env.js';

function isLoopbackHostname(hostname) {
  const host = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

function sanitizeEndpoint(raw) {
  const text = String(raw || '');
  try {
    const url = new URL(text);
    if (url.username) url.username = '***';
    if (url.password) url.password = '***';
    if (url.search) url.search = '?***';
    if (url.hash) url.hash = '#***';
    return url.toString();
  } catch {
    return text
      .replace(/(https?:\/\/)[^@\s]+@/gi, '$1***@')
      .replace(/([?&](?:access_token|token|api_key|key)=)[^&\s]+/gi, '$1***');
  }
}

function sanitizeProviderText(text, apiKey = '') {
  let out = sanitizeEndpoint(text);
  if (apiKey) out = out.split(String(apiKey)).join('***');
  return out;
}

// =============================================================================
// PROVIDER INTERFACE
// =============================================================================

class BaseLLMProvider {
  constructor(name, apiKey, options = {}) {
    this.name = name;
    this.apiKey = apiKey;
    this.model = options.model || null;
    // Scanner hardening: operator-supplied --base-url must be http(s).
    // Rejects file:// or other schemes that could exfiltrate credentials.
    if (options.baseUrl) {
      let parsed;
      try {
        parsed = new URL(options.baseUrl);
      } catch {
        parsed = null;
      }
      if (!parsed || (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')) {
        throw new Error(`Invalid LLM base URL scheme (http/https only): ${sanitizeEndpoint(options.baseUrl).slice(0, 120)}`);
      }
      if (parsed.protocol === 'http:' && !isLoopbackHostname(parsed.hostname) && process.env.PRAXIS_ALLOW_INSECURE_HTTP !== '1') {
        throw new Error(`Insecure HTTP LLM endpoint refused: ${sanitizeEndpoint(options.baseUrl).slice(0, 120)} (use HTTPS, loopback, or PRAXIS_ALLOW_INSECURE_HTTP=1)`);
      }
    }
    this.baseUrl = options.baseUrl || null;
    this.think = options.think || false;
    this.thinkLevel = options.thinkLevel || 'high';
  }

  /**
   * Send a prompt to the LLM and get a text response.
   */
  async complete(systemPrompt, userPrompt, _options = {}) {
    throw new Error(`${this.name}.complete() not implemented`);
  }

  /** Whether this provider guarantees schema-shaped structured output. */
  get supportsStructuredOutput() { return false; }

  /**
   * Complete with JSON matching `schema` (DES-04 unified contract).
   * Providers with native structured output (Anthropic tool-use,
   * OpenAI-compatible function calling on supported models) delegate to
   * completeWithTools; everyone else falls back to a jsonMode completion
   * parsed and required-key-validated here.
   *
   * @returns {Promise<object|null>} parsed object, or null on parse/validation failure
   */
  async completeStructured(systemPrompt, userPrompt, schema, options = {}) {
    if (this.supportsStructuredOutput && typeof this.completeWithTools === 'function') {
      return this.completeWithTools(systemPrompt, userPrompt, options.toolName || 'structured_output', schema, options);
    }
    const schemaText = schema ? `\n\nRespond with JSON matching this schema:\n${JSON.stringify(schema)}` : '';
    const text = await this.complete(`${systemPrompt}${schemaText}`, userPrompt, { ...options, jsonMode: true });
    const cleaned = String(text || '').replace(/^```(?:json)?\s*/i, '').replace(/\s*```\s*$/i, '').trim();
    let parsed;
    try {
      parsed = JSON.parse(cleaned);
    } catch {
      return null;
    }
    if (schema?.required?.length && parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      for (const key of schema.required) {
        if (!(key in parsed)) return null;
      }
    }
    return parsed;
  }

  /**
   * Stream a completion as an async iterable of text chunks.
   * Default implementation falls back to complete() and yields the whole
   * response at once — providers that support real streaming should override.
   */
  async *stream(systemPrompt, userPrompt, options = {}) {
    const text = await this.complete(systemPrompt, userPrompt, options);
    if (text) yield text;
  }

  /**
   * Classify security findings using the LLM.
   */
  async classify(findings, context) {
    const system = 'You are a security expert. Classify each finding as REAL or FALSE_POSITIVE. For REAL findings, provide a specific fix.';
    const schema = {
      type: 'object',
      required: ['classifications'],
      properties: {
        classifications: {
          type: 'array',
          items: {
            type: 'object',
            required: ['id', 'classification'],
            properties: {
              id: { type: 'string' },
              classification: { type: 'string', enum: ['REAL', 'FALSE_POSITIVE'] },
              reason: { type: 'string' },
              fix: { type: ['string', 'null'] },
            },
          },
        },
      },
    };
    const attemptBatch = async (batch) => {
      const prompt = this.buildClassificationPrompt(batch, context);
      const structured = await this.completeStructured(system, prompt, schema, {
        maxTokens: 4096, think: this.think, thinkLevel: this.thinkLevel, toolName: 'classify_findings',
      });
      let results = this.normalizeClassifications(structured);
      if (!results.length) {
        const response = await this.complete(system, prompt, { maxTokens: 4096, jsonMode: true, think: this.think, thinkLevel: this.thinkLevel });
        results = this.parseJSON(response);
      }
      return results;
    };

    let results = await attemptBatch(findings);
    // Id-less verdicts from a multi-finding batch cannot be matched back to
    // a finding — drop them (coverage repair below re-asks per finding).
    // For a single-finding batch, assign that finding's id instead.
    if (findings.length === 1) {
      const onlyId = `${findings[0].file}:${findings[0].line}`;
      results = results.map(r => (r && !r.id) ? { ...r, id: onlyId } : r);
    } else {
      results = results.filter(r => r && r.id);
    }
    // Coverage repair: weak models ignore batch instructions and return one
    // verdict (or none) for many findings. Re-classify uncovered findings
    // one at a time — single-finding prompts reliably yield one verdict.
    const covered = new Set(results.map(r => r && r.id));
    const missing = findings.filter(f => !covered.has(`${f.file}:${f.line}`));
    for (const f of missing) {
      try {
        const singles = await attemptBatch([f]);
        const one = singles.find(r => r && (r.id === `${f.file}:${f.line}` || !r.id)) || singles[0];
        if (one) results.push({ ...one, id: one.id || `${f.file}:${f.line}` });
      } catch { /* best effort per finding; batch verdicts already collected */ }
    }
    return results;
  }

  buildClassificationPrompt(findings, _context) {
    const items = findings.map(f => {
      const safe = redactFinding(f);
      return {
        id: `${safe.file}:${safe.line}`,
        rule: safe.rule,
        severity: safe.severity,
        title: safe.title,
        matched: safe.matched?.slice(0, 100),
        description: safe.description,
      };
    });

    return `Classify each finding as REAL or FALSE_POSITIVE. For REAL findings, provide a specific fix.

Respond with JSON array ONLY:
[{"id":"<id>","classification":"REAL"|"FALSE_POSITIVE","reason":"<brief reason>","fix":"<specific fix or null>"}]

Findings:
${JSON.stringify(items, null, 2)}`;
  }

  /**
   * Normalize a parsed classify() payload to an array. Models asked for a
   * bare JSON array frequently wrap it (`{"classifications":[...]}`,
   * `{"results":[...]}`); returning the raw object made callers throw
   * "classifications is not iterable" and silently lose every verdict
   * (E2E defect, 2026-12-12). Contract: classify() always returns an array.
   */
  normalizeClassifications(parsed) {
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === 'object') {
      for (const key of ['classifications', 'results', 'items', 'findings', 'data']) {
        if (Array.isArray(parsed[key])) return parsed[key];
      }
      // Single-verdict object (weak models answering a batch with one
      // object) — wrap so callers iterate one verdict instead of throwing.
      if (typeof parsed.classification === 'string') return [parsed];
    }
    return [];
  }

  parseJSON(text) {
    const cleaned = text
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```\s*$/i, '')
      .trim();
    try {
      return this.normalizeClassifications(JSON.parse(cleaned));
    } catch {
      return [];
    }
  }
}

// =============================================================================
// ANTHROPIC PROVIDER (Claude)
// =============================================================================

class AnthropicProvider extends BaseLLMProvider {
  constructor(apiKey, options = {}) {
    super('Anthropic', apiKey, options);
    this.model = options.model || 'claude-haiku-4-5-20251001';
    this.baseUrl = options.baseUrl || 'https://api.anthropic.com/v1/messages';
  }

  /** Whether this provider supports guaranteed-JSON tool-use output */
  get supportsStructuredOutput() { return true; }

  async complete(systemPrompt, userPrompt, options = {}) {
    const timeoutMs = options.timeoutMs ?? 60_000;
    const response = await fetch(this.baseUrl, { redirect: 'error',
      method: 'POST',
      headers: {
        'x-api-key': this.apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        model: options.model || this.model,
        max_tokens: options.maxTokens || 2048,
        system: systemPrompt,
        messages: [{ role: 'user', content: userPrompt }],
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new Error(`Anthropic API error: HTTP ${response.status} ${sanitizeProviderText(body.slice(0, 200), this.apiKey)}`);
    }

    const data = await response.json();
    return data.content?.[0]?.text || '';
  }

  /**
   * Complete with guaranteed-JSON output via Anthropic tool-use API.
   * The LLM is forced to call the named tool, so the response always matches
   * the provided JSON Schema — no regex cleanup needed.
   *
   * @param {string} systemPrompt
   * @param {string} userPrompt
   * @param {string} toolName       — Name of the forced tool call
   * @param {object} inputSchema    — JSON Schema for the tool's input
   * @param {object} options        — { maxTokens, model }
   * @returns {Promise<object|null>} — Parsed tool input object, or null on failure
   */
  async completeWithTools(systemPrompt, userPrompt, toolName, inputSchema, options = {}) {
    const timeoutMs = options.timeoutMs ?? 60_000;
    const response = await fetch(this.baseUrl, { redirect: 'error',
      method: 'POST',
      headers: {
        'x-api-key': this.apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        model: options.model || this.model,
        max_tokens: options.maxTokens || 2048,
        system: systemPrompt,
        messages: [{ role: 'user', content: userPrompt }],
        tools: [{
          name: toolName,
          description: `Report ${toolName} results`,
          input_schema: inputSchema,
        }],
        tool_choice: { type: 'tool', name: toolName },
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new Error(`Anthropic API error: HTTP ${response.status} ${sanitizeProviderText(body.slice(0, 200), this.apiKey)}`);
    }

    const data = await response.json();
    const toolUse = data.content?.find(b => b.type === 'tool_use');
    return toolUse?.input ?? null;
  }
}

// =============================================================================
// OPENAI PROVIDER (GPT-4o, etc.)
// =============================================================================

class OpenAIProvider extends BaseLLMProvider {
  constructor(apiKey, options = {}) {
    super('OpenAI', apiKey, options);
    this.model = options.model || 'gpt-5.5';
    this.baseUrl = options.baseUrl || 'https://api.openai.com/v1/chat/completions';
  }

  async complete(systemPrompt, userPrompt, options = {}) {
    const body = {
      model: options.model || this.model,
      max_tokens: options.maxTokens || 2048,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    };
    if (options.jsonMode) body.response_format = { type: 'json_object' };
    if (options.think) {
      body.reasoning_effort = options.thinkLevel || 'high';
      body.max_tokens = options.maxTokens || 16384;
    }

    const send = async (maxTokens) => {
      const reqBody = { ...body, max_tokens: maxTokens };
      const response = await fetch(this.baseUrl, { redirect: 'error',
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(reqBody),
        signal: AbortSignal.timeout(options.timeoutMs ?? 60_000),
      });

      if (!response.ok) {
        throw new Error(`OpenAI API error: HTTP ${response.status}`);
      }

      return response.json();
    };

    const data = await send(body.max_tokens);
    const choice = data.choices?.[0];
    let content = choice?.message?.content || '';
    // Reasoning models (DeepSeek/o-series/Step) count hidden reasoning_tokens against
    // max_tokens and can finish_reason==='length' with empty content; retry once with headroom.
    if (!content.trim() && choice?.finish_reason === 'length' && body.max_tokens < 16384) {
      const expanded = Math.min(Math.max(body.max_tokens * 3, 8192), 16384);
      const retry = await send(expanded);
      content = retry.choices?.[0]?.message?.content || '';
    }
    return content;
  }

  /**
   * Streaming variant for the OpenAI Chat Completions SSE protocol.
   * Yields content tokens as they arrive. Inherited by every
   * OpenAI-compatible provider (DeepSeek, Kimi, xAI, OpenRouter).
   */
  async *stream(systemPrompt, userPrompt, options = {}) {
    const body = {
      model: this.model,
      max_tokens: options.maxTokens || 2048,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
      stream: true,
    };
    if (options.think) {
      body.reasoning_effort = options.thinkLevel || 'high';
      body.max_tokens = options.maxTokens || 16384;
    }

    const response = await fetch(this.baseUrl, { redirect: 'error',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type':  'application/json',
        'Accept':        'text/event-stream',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(options.timeoutMs ?? 60_000),
    });

    if (!response.ok) {
      const errBody = await response.text().catch(() => '');
      throw new Error(`${this.name} API error: HTTP ${response.status} ${sanitizeProviderText(errBody.slice(0, 200), this.apiKey)}`);
    }

    const reader  = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer    = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      // SSE events are separated by blank lines; parse line-by-line and only
      // act on `data: ` payloads. Everything else (event:, id:, comments) ignored.
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? ''; // keep trailing partial line for next chunk

      for (const raw of lines) {
        const line = raw.trim();
        if (!line.startsWith('data:')) continue;
        const payload = line.slice(5).trim();
        if (!payload || payload === '[DONE]') continue;
        try {
          const evt = JSON.parse(payload);
          const delta = evt.choices?.[0]?.delta;
          // Token text (delta.content) — yield as-is. Some providers also send
          // tool_calls; ignored here since the REPL doesn't use tools yet.
          if (delta?.content) yield delta.content;
        } catch { /* malformed chunk — skip */ }
      }
    }
  }
}

// =============================================================================
// GOOGLE PROVIDER (Gemini)
// =============================================================================

class GoogleProvider extends BaseLLMProvider {
  constructor(apiKey, options = {}) {
    super('Google', apiKey, options);
    this.model = options.model || 'gemini-2.0-flash';
  }

  async complete(systemPrompt, userPrompt, options = {}) {
    const model = options.model || this.model;
    const apiBase = (this.baseUrl || 'https://generativelanguage.googleapis.com/v1beta').replace(/\/+$/, '');
    const url = `${apiBase}/models/${model}:generateContent`;
    const generationConfig = { maxOutputTokens: options.maxTokens || 2048 };
    if (options.jsonMode) generationConfig.responseMimeType = 'application/json';

    const response = await fetch(url, { redirect: 'error', // praxis-ignore SSRF_USER_URL_FETCH - operator-set base URL, scheme-validated in constructor
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': this.apiKey,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents: [{ parts: [{ text: userPrompt }] }],
        generationConfig,
      }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 60_000),
    });

    if (!response.ok) {
      throw new Error(`Google API error: HTTP ${response.status}`);
    }

    const data = await response.json();
    return data.candidates?.[0]?.content?.parts?.[0]?.text || '';
  }
}

// =============================================================================
// OLLAMA PROVIDER (Local models)
// =============================================================================

/** Normalize an Ollama endpoint: root URLs gain `/api/chat`, explicit paths preserved. */
export function normalizeOllamaUrl(raw) {
  let url = String(raw || '').trim();
  if (!url) url = 'http://127.0.0.1:11434/api/chat';
  if (!/^https?:\/\//i.test(url)) url = `http://${url}`;
  try {
    const u = new URL(url);
    if (u.pathname === '/' || u.pathname === '') u.pathname = '/api/chat';
    return u.toString().replace(/\/$/, '');
  } catch {
    return url.replace(/\/$/, '');
  }
}

class OllamaProvider extends BaseLLMProvider {
  constructor(apiKey, options = {}) {
    super('Ollama', null, options);
    this.model = options.model || process.env.PRAXIS_LLM_MODEL || process.env.OLLAMA_MODEL || 'gemma4:e4b';
    this.baseUrl = normalizeOllamaUrl(options.baseUrl || process.env.OLLAMA_BASE_URL || process.env.OLLAMA_HOST || 'http://127.0.0.1:11434/api/chat');
    this.contextWindow = options.contextWindow || options.numCtx || options.num_ctx || null;
    this.timeoutMs = options.timeoutMs ?? 120_000;
  }

  async complete(systemPrompt, userPrompt, options = {}) {
    const body = {
      model: options.model || this.model,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
      stream: false,
    };
    if (options.jsonMode) body.format = 'json';
    const numCtx = options.numCtx ?? options.num_ctx ?? this.contextWindow;
    if (numCtx) body.options = { num_ctx: Number(numCtx) };
    let response;
    try {
      response = await fetch(this.baseUrl, { redirect: 'error',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(options.timeoutMs ?? this.timeoutMs ?? 120_000),
      });
    } catch (err) {
      const cause = err?.cause?.code || err?.cause?.message || err?.message || String(err);
      throw new Error(`Ollama request to ${sanitizeEndpoint(this.baseUrl)} failed (${sanitizeProviderText(cause, this.apiKey)})`, { cause: err });
    }

    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      throw new Error(`Ollama error: HTTP ${response.status}${detail ? ` ${sanitizeProviderText(detail.slice(0, 200), this.apiKey)}` : ''}`);
    }

    const data = await response.json();
    return data.message?.content || '';
  }
}

// =============================================================================
// GEMMA 4 PROVIDER
// Uses Ollama's structured output (format: schema) for guaranteed JSON —
// no regex parsing, no silent dropped findings.
// =============================================================================

const CLASSIFY_SCHEMA = {
  type: 'object',
  properties: {
    results: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id:             { type: 'string' },
          classification: { type: 'string', enum: ['REAL', 'FALSE_POSITIVE'] },
          reason:         { type: 'string' },
          fix:            { type: ['string', 'null'] },
        },
        required: ['id', 'classification', 'reason', 'fix'],
      },
    },
  },
  required: ['results'],
};

class GemmaProvider extends OllamaProvider {
  constructor(options = {}) {
    super(null, {
      model:   options.model   || 'gemma4:e4b',
      baseUrl: options.baseUrl || 'http://localhost:11434/api/chat',
    });
    this.name = 'Gemma4';
    // 256K tokens for 27b/31b, 128K for e4b — set conservatively high
    this.contextWindow = options.model?.includes('27b') ? 131072 : 65536;
  }

  /**
   * Classify using Ollama structured output (format: schema).
   * Gemma 4 has trained-in function calling — the schema is enforced at the
   * token level, so the response is always valid JSON matching CLASSIFY_SCHEMA.
   */
  async classify(findings, context) {
    const prompt = this.buildClassificationPrompt(findings, context);

    const response = await fetch(this.baseUrl, { redirect: 'error',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model:  this.model,
        format: CLASSIFY_SCHEMA,
        stream: false,
        options: { num_ctx: this.contextWindow },
        messages: [
          { role: 'system', content: 'You are a security expert. Classify each finding as REAL or FALSE_POSITIVE and suggest a fix.' },
          { role: 'user',   content: prompt },
        ],
      }),
      signal: AbortSignal.timeout(60_000),
    });

    if (!response.ok) {
      throw new Error(`Gemma4/Ollama error: HTTP ${response.status}`);
    }

    const data = await response.json();
    const text = data.message?.content || '';

    try {
      const parsed = JSON.parse(text);
      return this.normalizeClassifications(parsed);
    } catch {
      // Fallback: schema enforcement failed (old Ollama version) — try regex parse
      return this.parseJSON(text);
    }
  }
}

// =============================================================================
// OPENAI-COMPATIBLE PROVIDER
// Handles Groq, Together AI, Mistral API, LM Studio, Azure OpenAI, Bedrock
// proxy, and any other endpoint that speaks /v1/chat/completions.
// =============================================================================

// Well-known OpenAI-compatible base URLs and their default models.
const OPENAI_COMPATIBLE_PRESETS = {
  'gpt-5.5':      { baseUrl: 'https://api.openai.com/v1/chat/completions',           model: 'gpt-5.5',                    envKey: 'OPENAI_API_KEY' },
  'gpt-5.5-pro':  { baseUrl: 'https://api.openai.com/v1/chat/completions',           model: 'gpt-5.5-pro',                envKey: 'OPENAI_API_KEY' },
  'gpt-5.4':      { baseUrl: 'https://api.openai.com/v1/chat/completions',           model: 'gpt-5.4',                    envKey: 'OPENAI_API_KEY' },
  'gpt-5.4-mini': { baseUrl: 'https://api.openai.com/v1/chat/completions',           model: 'gpt-5.4-mini',               envKey: 'OPENAI_API_KEY' },
  'gpt-5.4-nano': { baseUrl: 'https://api.openai.com/v1/chat/completions',           model: 'gpt-5.4-nano',               envKey: 'OPENAI_API_KEY' },
  groq:       { baseUrl: 'https://api.groq.com/openai/v1/chat/completions',         model: 'llama-3.3-70b-versatile',    envKey: 'GROQ_API_KEY' },
  together:   { baseUrl: 'https://api.together.xyz/v1/chat/completions',             model: 'meta-llama/Llama-3-70b-chat-hf', envKey: 'TOGETHER_API_KEY' },
  mistral:    { baseUrl: 'https://api.mistral.ai/v1/chat/completions',               model: 'mistral-large-latest',       envKey: 'MISTRAL_API_KEY' },
  cohere:     { baseUrl: 'https://api.cohere.com/compatibility/v1/chat/completions', model: 'command-r-plus',             envKey: 'COHERE_API_KEY' },
  deepseek:   { baseUrl: 'https://api.deepseek.com/v1/chat/completions',             model: 'deepseek-v4-pro',            envKey: 'DEEPSEEK_API_KEY' },
  'deepseek-flash': { baseUrl: 'https://api.deepseek.com/v1/chat/completions',      model: 'deepseek-v4-flash',          envKey: 'DEEPSEEK_API_KEY' },
  perplexity: { baseUrl: 'https://api.perplexity.ai/chat/completions',               model: 'llama-3.1-sonar-large-128k-online', envKey: 'PERPLEXITY_API_KEY' },
  lmstudio:   { baseUrl: 'http://localhost:1234/v1/chat/completions',                model: null,                         envKey: null },
  xai:        { baseUrl: 'https://api.x.ai/v1/chat/completions',                    model: 'grok-3-mini',                envKey: 'XAI_API_KEY' },
  kimi:       { baseUrl: 'https://api.moonshot.ai/v1/chat/completions',             model: 'kimi-k2.6',                  envKey: 'MOONSHOT_API_KEY' },
  moonshot:   { baseUrl: 'https://api.moonshot.ai/v1/chat/completions',             model: 'kimi-k2.6',                  envKey: 'MOONSHOT_API_KEY' },
  // Gemma 4 via Ollama — runs fully local, no API key required
  // e4b: MoE 4B active params, ~8GB RAM;  27b: dense, ~20GB RAM
  gemma4:     { baseUrl: 'http://localhost:11434/v1/chat/completions',               model: 'gemma4:e4b',                 envKey: null },
  'gemma4:27b': { baseUrl: 'http://localhost:11434/v1/chat/completions',             model: 'gemma4:27b',                 envKey: null },
};

class OpenAICompatibleProvider extends OpenAIProvider {
  constructor(name, apiKey, options = {}) {
    super(apiKey, options);
    this.name = name;
  }

  /** Models known to support OpenAI function calling reliably */
  get supportsStructuredOutput() {
    return /kimi|moonshot|gpt-4|gpt-5|grok|deepseek|mistral-large/i.test(this.model || '');
  }

  async complete(systemPrompt, userPrompt, options = {}) {
    const body = {
      model: options.model || this.model,
      max_tokens: options.maxTokens || 2048,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    };
    if (options.jsonMode) body.response_format = { type: 'json_object' };
    if (options.think) {
      body.reasoning_effort = options.thinkLevel || 'high';
      body.max_tokens = options.maxTokens || 16384;
    }

    const send = async (maxTokens) => {
      const response = await fetch(this.baseUrl, { redirect: 'error',
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ ...body, max_tokens: maxTokens }),
        signal: AbortSignal.timeout(options.timeoutMs ?? 60_000),
      });

      if (!response.ok) {
        const errBody = await response.text().catch(() => '');
        throw new Error(`${this.name} API error: HTTP ${response.status} ${sanitizeProviderText(errBody.slice(0, 200), this.apiKey)}`);
      }
      return response.json();
    };

    const extract = (data) => {
      const msg = data.choices?.[0]?.message;
      // Kimi K2.6 thinking mode: actual answer in `content`; `reasoning_content` is internal thinking only
      // With jsonMode, rely only on content (json_object format guarantees it); otherwise fall back to reasoning
      if (options.jsonMode) return msg?.content || '';
      return msg?.content || msg?.reasoning_content || '';
    };

    const data = await send(body.max_tokens);
    let content = extract(data);
    // Mirror OpenAIProvider: reasoning models can finish_reason==='length'
    // with empty visible content; retry once with expanded headroom.
    const choice = data.choices?.[0];
    if (!content.trim() && choice?.finish_reason === 'length' && body.max_tokens < 16384) {
      const expanded = Math.min(Math.max(body.max_tokens * 3, 8192), 16384);
      content = extract(await send(expanded));
    }
    return content;
  }

  /**
   * Complete with structured output via OpenAI tool-use format.
   * Used by DeepAnalyzer multi-tier pipeline on non-Anthropic providers.
   */
  async completeWithTools(systemPrompt, userPrompt, toolName, inputSchema, options = {}) {
    const response = await fetch(this.baseUrl, { redirect: 'error',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: options.model || this.model,
        max_tokens: options.maxTokens || 2048,
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userPrompt },
        ],
        tools: [{
          type: 'function',
          function: {
            name: toolName,
            description: `Report ${toolName} results`,
            parameters: inputSchema,
          },
        }],
        tool_choice: 'required',
      }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 60_000),
    });

    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new Error(`${this.name} API error: HTTP ${response.status} ${sanitizeProviderText(body.slice(0, 200), this.apiKey)}`);
    }

    const data = await response.json();
    const toolCall = data.choices?.[0]?.message?.tool_calls?.[0];
    if (!toolCall) return null;

    try {
      return JSON.parse(toolCall.function.arguments);
    } catch {
      return null;
    }
  }
}

// =============================================================================
// FACTORY
// =============================================================================

/**
 * Create an LLM provider instance.
 *
 * @param {string} provider — 'anthropic' | 'openai' | 'google' | 'ollama'
 *                            or any preset: 'groq' | 'together' | 'mistral' |
 *                            'cohere' | 'deepseek' | 'perplexity' | 'lmstudio' | 'xai'
 * @param {string} apiKey   — API key (null for Ollama/LM Studio)
 * @param {object} options  — { model, baseUrl }
 *                            baseUrl overrides the default for any provider.
 */
export function createProvider(provider, apiKey, options = {}) {
  const name = provider.toLowerCase();

  // First-class providers
  switch (name) {
    case 'anthropic':
    case 'claude':
      return new AnthropicProvider(apiKey, options);
    case 'openai':
    case 'gpt':
      return new OpenAIProvider(apiKey, options);
    case 'google':
    case 'gemini':
      return new GoogleProvider(apiKey, options);
    case 'ollama':
    case 'local':
      return new OllamaProvider(apiKey, options);
    case 'gemma4':
    case 'gemma':
      // Gemma 4 via Ollama — structured output, no API key needed
      return new GemmaProvider({
        model:   options.model,
        baseUrl: options.baseUrl,
      });
  }

  // OpenAI-compatible presets
  if (OPENAI_COMPATIBLE_PRESETS[name]) {
    const preset = OPENAI_COMPATIBLE_PRESETS[name];
    return new OpenAICompatibleProvider(
      // Capitalise for display: "groq" → "Groq"
      name.charAt(0).toUpperCase() + name.slice(1),
      apiKey,
      {
        baseUrl:    options.baseUrl || preset.baseUrl,
        model:      options.model   || preset.model || 'default',
        think:      options.think,
        thinkLevel: options.thinkLevel,
      }
    );
  }

  // Unknown name but caller supplied a baseUrl — treat as generic OpenAI-compatible
  if (options.baseUrl) {
    return new OpenAICompatibleProvider(provider, apiKey, options);
  }

  throw new Error(
    `Unknown LLM provider: "${provider}".\n` +
    `Built-in: anthropic, openai, google, ollama\n` +
    `Presets:  gpt-5.5, gpt-5.5-pro, gpt-5.4, gpt-5.4-mini, gpt-5.4-nano, groq, together, mistral, cohere, deepseek, deepseek-flash, perplexity, lmstudio, xai, kimi\n` +
    `Custom:   pass any name with --base-url <url>`
  );
}

/**
 * Auto-detect the best available LLM provider from environment variables.
 *
 * @param {string} rootPath  — Project root (for .env file scan)
 * @param {object} options   — { provider, baseUrl, model } explicit overrides
 */
export function autoDetectProvider(rootPath, options = {}) {
  // Env-driven defaults (.env is loaded into process.env at CLI startup).
  // Explicit CLI flags always win over environment variables.
  const opts = { ...options };
  if (!opts.model && process.env.PRAXIS_LLM_MODEL) {
    opts.model = process.env.PRAXIS_LLM_MODEL;
  }
  if (!opts.think && !opts.thinkLevel && process.env.PRAXIS_LLM_REASONING) {
    opts.think = true;
    opts.thinkLevel = process.env.PRAXIS_LLM_REASONING;
  }
  // Precedence: (1) explicit CLI flags, (2) PRAXIS_LLM_PROVIDER env,
  // (3) configured provider keys, (4) OPENAI_BASE_URL alone (keyless local).
  const explicitBaseUrl = Boolean(options.baseUrl);
  if (!opts.provider && !opts.local && process.env.PRAXIS_LLM_PROVIDER) {
    opts.provider = process.env.PRAXIS_LLM_PROVIDER;
  }
  // OPENAI_BASE_URL applies ONLY to openai/gpt (and the keyless-custom path
  // below) — never overwrite another named preset's baseUrl.
  const requested = (opts.provider || '').toLowerCase();
  const isOpenAIish = requested === 'openai' || requested === 'gpt';
  if (!opts.baseUrl && isOpenAIish && process.env.OPENAI_BASE_URL) {
    opts.baseUrl = process.env.OPENAI_BASE_URL;
  }

  // Explicit provider name requested
  if (opts.provider) {
    const apiKey = resolveApiKey(opts.provider, rootPath);
    const KEYLESS_PROVIDERS = new Set(['ollama', 'lmstudio', 'gemma4', 'local']);
    const knownProvider = requested === 'anthropic' || requested === 'claude'
      || requested === 'google' || requested === 'gemini'
      || requested === 'openai' || requested === 'gpt'
      || Boolean(OPENAI_COMPATIBLE_PRESETS[requested]);
    if (apiKey === null && knownProvider && !KEYLESS_PROVIDERS.has(requested) && !explicitBaseUrl) {
      // Missing key for a cloud provider: return null instead of building a
      // broken client that fires an opaque 401 at first use.
      return null;
    }
    return createProvider(opts.provider, apiKey, {
      model:      opts.model,
      baseUrl:    opts.baseUrl,
      think:      opts.think,
      thinkLevel: opts.thinkLevel,
    });
  }

  // --local: local Ollama regardless of env keys (explicit --provider above wins)
  if (opts.local) {
    return createProvider('ollama', null, {
      model:      opts.model,
      baseUrl:    opts.baseUrl,
      think:      opts.think,
      thinkLevel: opts.thinkLevel,
    });
  }

  // Explicit --base-url supplied without a provider name → openai-compatible with auto key
  if (explicitBaseUrl) {
    const apiKey = process.env.OPENAI_API_KEY || resolveApiKey('openai', rootPath) || '';
    return new OpenAICompatibleProvider('custom', apiKey, {
      baseUrl:    opts.baseUrl,
      model:      opts.model || 'default',
      think:      opts.think,
      thinkLevel: opts.thinkLevel,
    });
  }

  // Standard env-var auto-detection (first match wins)
  const envKeys = {
    ANTHROPIC_API_KEY: 'anthropic',
    OPENAI_API_KEY:    'openai',
    GOOGLE_API_KEY:    'google',
    GEMINI_API_KEY:    'google',
    GOOGLE_AI_API_KEY: 'google',
    GROQ_API_KEY:      'groq',
    TOGETHER_API_KEY:  'together',
    MISTRAL_API_KEY:   'mistral',
    COHERE_API_KEY:    'cohere',
    DEEPSEEK_API_KEY:  'deepseek',
    PERPLEXITY_API_KEY: 'perplexity',
    XAI_API_KEY:       'xai',
    MOONSHOT_API_KEY:  'kimi',
    KIMI_API_KEY:      'kimi',
  };

  for (const [envVar, providerName] of Object.entries(envKeys)) {
    if (process.env[envVar]) {
      const baseUrl = (providerName === 'openai' && process.env.OPENAI_BASE_URL)
        ? process.env.OPENAI_BASE_URL
        : undefined;
      return createProvider(providerName, process.env[envVar], {
        model:      opts.model,
        ...(baseUrl ? { baseUrl } : {}),
        think:      opts.think,
        thinkLevel: opts.thinkLevel,
      });
    }
  }

  // Check .env file — CFG-01 isolation: only when rootPath IS the operator's
  // cwd. A scanned target repo's .env is untrusted and must never supply keys.
  if (rootPath && isCwdDir(rootPath)) {
    const envPath = path.join(rootPath, '.env');
    if (fs.existsSync(envPath)) {
      try {
        const content = fs.readFileSync(envPath, 'utf-8');
        for (const [envVar, providerName] of Object.entries(envKeys)) {
          const match = content.match(new RegExp(`^${envVar}\\s*=\\s*["']?([^"'\\s]+)`, 'm'));
          if (match) {
            const baseUrl = (providerName === 'openai' && process.env.OPENAI_BASE_URL)
              ? process.env.OPENAI_BASE_URL
              : undefined;
            return createProvider(providerName, match[1], {
              model:      opts.model,
              ...(baseUrl ? { baseUrl } : {}),
              think:      opts.think,
              thinkLevel: opts.thinkLevel,
            });
          }
        }
      } catch { /* ignore */ }
    }
  }

  // Fallback: OPENAI_BASE_URL alone without any provider key -> local OpenAI-compatible server
  if (process.env.OPENAI_BASE_URL) {
    return new OpenAICompatibleProvider('custom', '', {
      baseUrl:    process.env.OPENAI_BASE_URL,
      model:      opts.model || 'default',
      think:      opts.think,
      thinkLevel: opts.thinkLevel,
    });
  }

  return null;
}

const PROVIDER_ENV_KEYS = {
  claude:    ['ANTHROPIC_API_KEY'],
  anthropic: ['ANTHROPIC_API_KEY'],
  gpt:       ['OPENAI_API_KEY'],
  openai:    ['OPENAI_API_KEY'],
  google:    ['GOOGLE_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_AI_API_KEY'],
  gemini:    ['GOOGLE_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_AI_API_KEY'],
  kimi:      ['MOONSHOT_API_KEY', 'KIMI_API_KEY'],
  moonshot:  ['MOONSHOT_API_KEY', 'KIMI_API_KEY'],
};

/**
 * Resolve an API key for a given provider name from env or .env file.
 */
function resolveApiKey(providerName, rootPath) {
  const name = providerName.toLowerCase();
  const preset = OPENAI_COMPATIBLE_PRESETS[name];
  const candidates = PROVIDER_ENV_KEYS[name] || [preset?.envKey || `${name.toUpperCase()}_API_KEY`];

  for (const envVar of candidates) {
    if (envVar && process.env[envVar]) return process.env[envVar];
  }

  // CFG-01 isolation: only read .env when rootPath is the operator's cwd —
  // never silently consume keys from a scanned target directory.
  if (rootPath && isCwdDir(rootPath)) {
    const envPath = path.join(rootPath, '.env');
    if (fs.existsSync(envPath)) {
      try {
        const content = fs.readFileSync(envPath, 'utf-8');
        for (const envVar of candidates) {
          if (!envVar) continue;
          const match = content.match(new RegExp(`^${envVar}\\s*=\\s*["']?([^"'\\s]+)`, 'm'));
          if (match) return match[1];
        }
      } catch { /* ignore */ }
    }
  }

  return null;
}

/** CFG-01: true only when rootPath is the operator's working directory. */
function isCwdDir(rootPath) {
  try { return path.resolve(rootPath) === path.resolve(process.cwd()); } catch { return false; }
}

/**
 * Describe the effective LLM configuration with strictly non-secret
 * metadata (CFG-01): provider, model, endpoint host, and where the
 * credential came from (`env` / `cwd:.env` / `global:~/.praxis/.env` /
 * CLI flags). Never returns or logs any raw key material.
 */
export function describeLlmConfig(rootPath, options = {}) {
  let provider;
  try { provider = autoDetectProvider(rootPath, options); } catch { provider = null; }
  if (!provider) {
    return { configured: false, provider: null, model: null, endpointHost: null, source: 'none', local: false };
  }
  const name = provider.name || null;
  const model = provider.model || options.model || process.env.PRAXIS_LLM_MODEL || null;
  let endpointHost = null;
  if (provider.baseUrl) {
    try { endpointHost = new URL(provider.baseUrl).host; } catch { endpointHost = null; }
  }
  const local = Boolean(options.local) || name === 'Ollama';
  let source;
  if (options.local) {
    source = 'cli:--local';
  } else {
    // Find the env var that supplied this provider's key (name only, never value).
    const keyVar = (() => {
      const lower = String(options.provider || name || '').toLowerCase();
      const preset = OPENAI_COMPATIBLE_PRESETS[lower];
      const candidates = PROVIDER_ENV_KEYS[lower] || [preset?.envKey || `${lower.toUpperCase()}_API_KEY`];
      return candidates.find(v => v && process.env[v]) || null;
    })();
    if (keyVar) {
      const origin = getEnvSource(keyVar);
      if (origin === 'cwd:.env') source = `cwd:.env (${keyVar})`;
      else if (origin === 'global:~/.praxis/.env') source = `global:~/.praxis/.env (${keyVar})`;
      else source = `env:${keyVar}`;
    } else if (options.baseUrl) {
      source = 'cli:--base-url';
    } else if (process.env.OPENAI_BASE_URL) {
      source = 'env:OPENAI_BASE_URL';
    } else {
      source = 'none';
    }
  }
  return { configured: true, provider: name, model, endpointHost, source, local };
}

export { OPENAI_COMPATIBLE_PRESETS };
export default { createProvider, autoDetectProvider };
