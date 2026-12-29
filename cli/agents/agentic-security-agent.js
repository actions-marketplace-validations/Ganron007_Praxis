/**
 * Agentic Security Agent
 * ========================
 *
 * Detects security vulnerabilities in AI agent implementations.
 * Covers the OWASP Top 10 for Agentic Applications (2026):
 *   ASI01 — Agent Goal Hijack
 *   ASI02 — Tool Misuse & Exploitation
 *   ASI03 — Identity & Privilege Abuse
 *   ASI04 — Agentic Supply Chain Vulnerabilities
 *   ASI05 — Unexpected Code Execution (RCE)
 *   ASI06 — Memory & Context Poisoning
 *
 * 48% of cybersecurity professionals identify agentic AI as
 * the top attack vector for 2026.
 */

import path from 'path';
import { BaseAgent } from './base-agent.js';

// =============================================================================
// AGENTIC SECURITY PATTERNS
// =============================================================================

export const PATTERNS = [
  // ── Goal Hijacking (ASI01) ───────────────────────────────────────────────
  {
    rule: 'AGENT_USER_INPUT_IN_SYSTEM_PROMPT',
    title: 'Agent: User Input in System Prompt / Goal',
    regex: /(?:system|instructions|goal|objective|persona)\s*[:=]\s*(?:`[^`]*\$\{|.*\+\s*(?:req\.|request\.|user|input|message|query|body))/g,
    severity: 'critical',
    cwe: 'CWE-74',
    owasp: 'A05:2025',
    description: 'User input concatenated into agent system prompt or goal definition. Enables agent goal hijacking — the attacker can rewrite the agent\'s objectives.',
    fix: 'Separate system instructions from user input. Use structured message roles (system vs user). Never interpolate user input into system prompts.',
  },
  {
    rule: 'AGENT_NO_GOAL_BOUNDARY',
    title: 'Agent: Missing Goal Boundary Enforcement',
    regex: /(?:agent|assistant|bot)[\s\S]{0,200}(?:system|instructions)\s*[:=]\s*(?:req\.|request\.|input|body|query|params)/g,
    severity: 'critical',
    cwe: 'CWE-284',
    owasp: 'A01:2025',
    description: 'Agent goal or system instructions set directly from external input without boundary enforcement.',
    fix: 'Hardcode agent goals. If customization is needed, validate against an allowlist of approved goal templates.',
  },

  // ── Tool Misuse (ASI02) ──────────────────────────────────────────────────
  {
    rule: 'AGENT_UNRESTRICTED_TOOLS',
    title: 'Agent: Unrestricted Tool Access',
    regex: /(?:tools|actions|capabilities|functions)\s*[:=]\s*(?:\[\s*\.{3}|"all"|'all'|"\*"|'\*'|Object\.keys|getAll|listAll)/g,
    severity: 'critical',
    cwe: 'CWE-269',
    owasp: 'A01:2025',
    description: 'Agent given wildcard or unbounded tool access. Prompt injection can trigger any available tool.',
    fix: 'Restrict agent tools to minimum required set. Use explicit allowlists, not wildcard access.',
  },
  {
    rule: 'AGENT_TOOL_NO_CONFIRMATION',
    title: 'Agent: Destructive Tools Without Human Confirmation',
    // Require an ENABLED auto-approve/auto-execute assignment — a disabled default
    // (`auto_approve_non_critical: bool = False`, `"auto_approved": 0`) is the fix, not the bug.
    regex: /(?:auto_approve\w*\s*[:=]\s*["']?(?:true|yes|1\b)|auto_execute\w*\s*[:=]\s*["']?(?:true|yes|1\b)|requireConfirmation\s*[:=]\s*false|confirm\s*[:=]\s*false|human_in_loop\s*[:=]\s*false|humanInTheLoop\s*[:=]\s*false|approval\s*[:=]\s*false)/gi,
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'A01:2025',
    description: 'Agent configured to auto-execute tools without human confirmation. Prompt injection can trigger destructive actions.',
    fix: 'Require human-in-the-loop confirmation for destructive operations (write, delete, send, pay).',
  },
  {
    rule: 'AGENT_TOOL_SHELL_ACCESS',
    title: 'Agent: Tool With Shell/Command Execution',
    regex: /(?:tools|functions)[\s\S]{0,500}(?:exec\s*\(|execSync|spawn|child_process|subprocess|os\.system|shell\s*[:=]\s*true)/g, // praxis-ignore AGENT_TOOL_SHELL_ACCESS — detector definition
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'Agent has access to a tool that executes shell commands. Prompt injection achieves RCE.',
    fix: 'Remove shell execution tools from agent capabilities. If needed, use strict command allowlists.',
  },
  {
    rule: 'AGENT_UNVALIDATED_TOOL_OUTPUT',
    title: 'Agent: Tool Output Used Without Validation',
    regex: /(?:tool_result|toolResult|function_result|tool_output)[\s\S]{0,200}(?:eval\s*\(|exec\s*\(|innerHTML|dangerouslySetInnerHTML|\.query\s*\(|\.execute\s*\()/g, // praxis-ignore AGENT_UNVALIDATED_TOOL_OUTPUT — detector definition
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'Tool output passed directly to dangerous sinks (eval, SQL, HTML). Poisoned tool results can achieve code execution.',
    fix: 'Validate and sanitize all tool outputs before using them in code execution, SQL queries, or HTML rendering.',
  },

  // ── Identity & Privilege Abuse (ASI03) ───────────────────────────────────
  {
    rule: 'AGENT_ESCALATED_PERMISSIONS',
    title: 'Agent: Runs With Elevated Permissions',
    // Match explicit configuration/assignment of admin/root/superuser/full-access
    // roles to an agent rather than prose mentioning "agent" near "permissions".
    regex: /\b(?:agent|bot|assistant)(?:Role|Permissions?|Privileges?|Access|Mode|_role|_permissions|_access)?\s*(?:\.\s*(?:role|permissions?|privileges?|access|mode|capabilities)\s*)?[:=]\s*['"`[]?\s*(?:admin|sudo|root|superuser|service[_-]?role|full[_-]?access|all[_-]?permissions|\*)\b/gi,
    severity: 'high',
    cwe: 'CWE-269',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'Agent configured with elevated permissions (admin, root, service-role). Prompt injection inherits these privileges.',
    fix: 'Apply principle of least privilege. Agents should have minimal permissions required for their specific task.',
  },
  {
    rule: 'AGENT_CREDENTIAL_FORWARDING',
    title: 'Agent: Credentials Passed Between Tools',
    regex: /\b(?:tool|callTool|executeTool|invokeTool|toolArgs|actionArgs|functionArgs)\b[^\n]{0,120}(?:credential|password|secret|token|apiKey|api_key)\s*[:=]/gi,
    severity: 'high',
    cwe: 'CWE-522',
    owasp: 'A07:2025',
    confidence: 'medium',
    description: 'Agent forwards credentials into tool or sub-agent invocations. Compromised tools can steal credentials.',
    fix: 'Scope credentials per-tool. Never forward authentication tokens between tool invocations.',
  },

  // ── Memory Poisoning (ASI06) ─────────────────────────────────────────────
  {
    rule: 'AGENT_MEMORY_USER_WRITE',
    title: 'Agent: User Input Written to Persistent Memory',
    regex: /(?:memory|context|history|state|knowledge)[\s\S]{0,100}(?:\.append|\.push|\.add|\.set|\.save|\.store|\.write|\.update)\s*\(\s*(?:user|input|message|query|req\.|request\.)/g,
    severity: 'high',
    cwe: 'CWE-472',
    owasp: 'A05:2025',
    description: 'User-controlled content written directly to agent persistent memory. Enables memory poisoning — attacker instructions persist across sessions.',
    fix: 'Sanitize and validate content before writing to agent memory. Separate user messages from system state.',
  },
  {
    rule: 'AGENT_MEMORY_NO_EXPIRY',
    title: 'Agent: Persistent Memory Without Expiration',
    // METH-03: require agent/LLM context before the memory write — a bare
    // `memory.save(...)` in ordinary web/data code is not agent memory.
    regex: /(?:agent|llm|assistant|chatbot|prompt|conversation)[\s\S]{0,200}(?:memory|longTermMemory|persistentState)[\s\S]{0,200}(?:save|store|persist|write)(?![\s\S]{0,200}(?:ttl|expir|maxAge|retention|cleanup|prune))/g,
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-404',
    owasp: 'A06:2025',
    confidence: 'low',
    description: 'Agent memory persists without expiration policy. Poisoned memories remain indefinitely.',
    fix: 'Set TTL or retention policies on agent memory. Implement periodic cleanup of stale entries.',
  },

  // ── Unbounded Execution ──────────────────────────────────────────────────
  {
    rule: 'AGENT_NO_ITERATION_LIMIT',
    title: 'Agent: Execution Loop Without Iteration Limit',
    regex: /(?:while\s*\(\s*true|for\s*\(\s*;\s*;\s*\)|loop\s*\{)[\s\S]{0,500}(?:agent|llm|completion|chat|generate|invoke)/g,
    severity: 'high',
    cwe: 'CWE-835',
    owasp: 'A06:2025',
    description: 'Agent runs in an unbounded loop without iteration limits. Enables denial of wallet and runaway costs.',
    fix: 'Set maxIterations or maxSteps limit on agent execution loops. Add timeout enforcement.',
  },
  {
    rule: 'AGENT_NO_TIMEOUT',
    title: 'Agent: No Timeout on Execution',
    regex: /(?:agent|AgentExecutor|runAgent|createAgent)\s*\(\s*\{(?:(?!timeout|maxTime|deadline|abort|signal).)*\}\s*\)/gs,
    severity: 'medium',
    cwe: 'CWE-400',
    owasp: 'A06:2025',
    confidence: 'low',
    description: 'Agent execution without timeout configuration. Runaway agents can consume unlimited resources.',
    fix: 'Set explicit timeout on agent execution. Use AbortController or equivalent mechanism.',
  },
  {
    rule: 'AGENT_NO_COST_LIMIT',
    title: 'Agent: No Spending/Token Limit',
    // METH-03: anchor on an actual LLM inference call — the bare word
    // "chat" (e.g. a `chatBot.` config key or comment) within 300 chars of
    // any `model:` assignment is not an unbounded LLM call.
    regex: /(?:chat\.completions\.create|completions\.create|messages\.create|generateContent|generate_content|responses\.create|llm\.(?:invoke|chat|generate)|\brunAgent\b|\bagent\.run\b)[\s\S]{0,300}(?:model|engine)\s*[:=](?![\s\S]{0,300}(?:max_tokens|maxTokens|budget|cost|limit|cap))/g,
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-770',
    owasp: 'A06:2025',
    confidence: 'low',
    description: 'Agent makes LLM calls without token or cost limits. Enables denial of wallet attacks.',
    fix: 'Set max_tokens on all LLM calls. Implement per-session cost budgets.',
  },

  // ── Multi-Agent Risks ────────────────────────────────────────────────────
  {
    rule: 'AGENT_RECURSIVE_INVOCATION',
    title: 'Agent: Recursive Self-Invocation',
    regex: /(?:agent|assistant)[\s\S]{0,200}(?:call|invoke|run|execute)\s*\([\s\S]{0,100}(?:self|this|agent|itself)/g,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-674',
    owasp: 'A06:2025',
    confidence: 'medium',
    description: 'Agent can recursively invoke itself or spawn sub-agents without depth limits. Enables infinite loops.',
    fix: 'Set max recursion depth for agent self-invocation. Track and limit sub-agent spawn depth.',
  },
  {
    rule: 'AGENT_CHAIN_NO_ISOLATION',
    title: 'Agent: Multi-Agent Chain Without Privilege Isolation',
    regex: /(?:pipe|chain|sequence|workflow)[\s\S]{0,300}(?:agent|step|task)[\s\S]{0,200}(?:agent|step|task)(?![\s\S]{0,200}(?:permission|scope|restrict|isolat))(?![\s\S]{0,160}\b(?:FROM|SELECT|JOIN)\b)/g,
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-269',
    owasp: 'A06:2025',
    confidence: 'low',
    description: 'Multi-agent pipeline without privilege isolation between steps. A compromised agent can escalate through the chain.',
    fix: 'Apply privilege isolation between agents in a chain. Each agent should have scoped permissions.',
  },

  // ── Output Safety ────────────────────────────────────────────────────────
  {
    rule: 'AGENT_OUTPUT_TO_ACTION',
    title: 'Agent: LLM Output Directly Triggers Actions',
    // Bound to LLM-named output variables calling side-effect methods directly on the output object/chain
    regex: /\b(?:llmOutput|llmResponse|aiOutput|aiResponse|modelOutput|completion|generatedText|agentOutput)\b[^\n;]{0,60}\.(?:execute|run|send|post|delete|pay|transfer|deploy)\s*\(/g,
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'LLM output directly triggers side-effect actions without validation. Hallucinated or injected outputs can cause unintended actions.',
    fix: 'Validate LLM output against expected schemas before executing side effects. Add human confirmation for irreversible actions.',
  },
  {
    rule: 'AGENT_NO_OUTPUT_SCHEMA',
    title: 'Agent: No Schema Validation on LLM Output',
    regex: /(?:JSON\.parse|json\.loads)\s*\(\s*(?:completion|response|output|result|generated|llm|ai|gpt|claude)(?![\s\S]{0,200}(?:schema|validate|zod|yup|joi|ajv|parse|safeParse|type_adapter))/g,
    severity: 'medium',
    cwe: 'CWE-20',
    owasp: 'A05:2025',
    description: 'LLM JSON output parsed without schema validation. Malformed or malicious output can cause unexpected behavior.',
    fix: 'Validate LLM structured output against a schema (Zod, Joi, Pydantic) before processing.',
  },

  // ── Credential Isolation ─────────────────────────────────────────────────
  {
    rule: 'AGENT_ENV_FILE_ACCESS',
    title: 'Agent: Reads .env Files Without Restriction',
    regex: /(?:readFile|readFileSync|fs\.read|open)\s*\(\s*(?:.*\.env|.*process\.env|.*dotenv)/g,
    severity: 'high',
    cwe: 'CWE-522',
    owasp: 'A04:2025',
    confidence: 'medium',
    description: 'Agent code reads .env files or loads dotenv directly. If the agent is compromised via prompt injection, all credentials in the environment file are exposed.',
    fix: 'Inject only the specific environment variables the agent needs, not the entire .env file. Use scoped credential providers.',
  },
  {
    rule: 'AGENT_NETWORK_AND_FILE_ACCESS',
    title: 'Agent: Both Network and File Access (Exfiltration Risk)',
    regex: /(?:tools|capabilities|functions)[\s\S]{0,800}(?:(?:fetch|http|request|axios|got|curl)[\s\S]{0,400}(?:read|file|fs|disk|path)|(?:read|file|fs|disk|path)[\s\S]{0,400}(?:fetch|http|request|axios|got|curl))/g,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-200',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'Agent has tools for both file access and network requests. This is the exfiltration combination: read credentials from disk, send them over the network.',
    fix: 'Separate file-reading agents from network-capable agents. If both are needed, add human-in-the-loop approval for network requests that follow file reads.',
  },
  {
    rule: 'AGENT_ENV_FORWARDED_TO_TOOL',
    title: 'Agent: Environment Variables Forwarded to Tool',
    // METH-03: require the env reference inside a tool-invocation statement
    // (same line, before any `;`) — reading an env var for an LLM client
    // `apiKey:` near unrelated "tool" text is not env-to-tool forwarding.
    regex: /\b(?:tool|invokeTool|executeTool|callTool|toolCall|functionCall)\b[^\n;]{0,120}(?:process\.env|os\.environ)|\{\s*\.\.\.(?:process\.env|os\.environ)[^\n;]{0,120}\b(?:tool|invoke|call|execute)\b/g,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-522',
    owasp: 'A04:2025',
    confidence: 'medium',
    description: 'Environment variables (which may contain secrets from Stripe Projects or similar) are forwarded directly to agent tools. A compromised tool receives credentials.',
    fix: 'Pass only the specific variables each tool needs. Never forward the entire process.env to tool invocations.',
  },

  // ── Audit & Observability ────────────────────────────────────────────────
  {
    rule: 'AGENT_NO_AUDIT_LOG',
    title: 'Agent: Tool Invocations Not Logged',
    // METH-03: require an actual invocation (`name(` — bare identifiers like
    // `show_tool_calls` cookies or metric names are not invocations), with
    // the negative lookahead immediately after the match (the previous
    // leading `[\s\S]{0,300}` let the engine skip past logging calls).
    regex: /\b(?:tool_call|function_call|executeTool|callTool|tool\.run)\s*\((?![\s\S]{0,300}(?:\blog\b|audit|record|track|monitor|trace|emit|publish))/g,
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-778',
    owasp: 'A09:2025',
    confidence: 'low',
    description: 'Agent tool invocations are not being logged or audited. Makes incident response and forensics impossible.',
    fix: 'Log all tool invocations including: tool name, arguments, caller identity, timestamp, and result status.',
  },
];

// =============================================================================
// AGENTIC SECURITY AGENT
// =============================================================================

export class AgenticSecurityAgent extends BaseAgent {
  constructor() {
    super(
      'AgenticSecurityAgent',
      'Detect AI agent security vulnerabilities — goal hijacking, tool misuse, memory poisoning, unbounded execution',
      'llm'
    );
  }

  async analyze(context) {
    const { files } = context;

    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.rb', '.go'].includes(ext);
    });

    let findings = [];
    for (const file of codeFiles) {
      findings = findings.concat(this.scanFileWithPatterns(file, PATTERNS));
    }
    return findings;
  }
}

export default AgenticSecurityAgent;
