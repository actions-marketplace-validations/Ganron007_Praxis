/**
 * MCP Security Agent
 * ===================
 *
 * Detects security vulnerabilities in MCP (Model Context Protocol)
 * server implementations. MCP servers are the new attack surface
 * for AI-powered applications.
 *
 * In 2026, 30+ CVEs were filed against MCP servers in 60 days.
 * 82% of implementations are prone to path traversal.
 *
 * Checks: tool poisoning, unauthenticated endpoints, overprivileged
 * tools, input injection, missing rate limiting, credential exposure,
 * unsafe transport.
 *
 * Maps to: OWASP Agentic AI ASI02 (Tool Misuse), ASI03 (Privilege Abuse)
 */

import fs from 'fs';
import path from 'path';
import os from 'os';
import { BaseAgent, createFinding } from './base-agent.js';
import { lookupTrust, listKnown } from '../utils/mcp-trust.js';
import { ThreatIntel } from '../utils/threat-intel.js';
import { displayPath } from '../core/paths.js';
import { stripCommentsForPresence } from '../utils/strip-comments.js';

// =============================================================================
// MCP SECURITY PATTERNS
// =============================================================================

export const PATTERNS = [
  // ── Tool Poisoning & Validation ──────────────────────────────────────────
  {
    rule: 'MCP_NO_TOOL_VALIDATION',
    title: 'MCP: Tool Call Without Validation',
    regex: /(?:tools\/call|tool_call|callTool|executeTool)\s*\(/g,
    severity: 'high',
    cwe: 'CWE-20',
    owasp: 'A05:2025',
    confidence: 'medium',
    description: 'MCP tool invocation without visible tool-name validation or allowlisting. Attackers can invoke arbitrary tools via tool poisoning.',
    fix: 'Validate tool names against an explicit allowlist before execution',
  },
  {
    rule: 'MCP_DYNAMIC_TOOL_REGISTRATION',
    title: 'MCP: Dynamic Tool Registration from External Source',
    regex: /(?:registerTool|addTool|server\.tool)\s*\(\s*(?:req\.|request\.|body\.|data\.|input\.|params\.)/g,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'Tool registration from external/user input allows attackers to inject malicious tool definitions (tool poisoning attack).',
    fix: 'Only register tools from trusted, hardcoded definitions. Never accept tool definitions from user input.',
  },

  // ── Authentication & Access Control ──────────────────────────────────────
  {
    rule: 'MCP_NO_AUTH_TRANSPORT',
    title: 'MCP: Server Without Authentication',
    regex: /(?:McpServer|Server|createServer)\s*\(\s*\{(?:(?!auth|token|apiKey|bearer|jwt|session|credential).)*\}\s*\)/gs,
    severity: 'critical',
    cwe: 'CWE-306',
    owasp: 'A07:2025',
    confidence: 'medium',
    description: 'MCP server created without any authentication configuration. Any client can connect and invoke tools.',
    fix: 'Add authentication to MCP server transport: API key validation, JWT verification, or OAuth',
  },
  {
    rule: 'MCP_STDIO_NO_SANDBOX',
    title: 'MCP: stdio Transport Without Sandbox',
    // Anchored to actual MCP context: the transport class itself, or a transport/type field
    // whose value is stdio. An earlier version matched the bare substring instead, so every
    // `stdio: 'pipe'` in a child_process call and every comment merely mentioning stdio was
    // reported — 49 of Praxis's own 50 hits for this rule were that mistake, and it was the
    // single largest source of noise in a self-scan. Keep this comment free of the class name
    // or it will match itself.
    regex: /StdioServerTransport|(?:transport|type)["']?\s*[:=]\s*["']?stdio\b/g, // praxis-ignore MCP_STDIO_NO_SANDBOX - this line necessarily names the pattern
    severity: 'medium',
    cwe: 'CWE-269',
    owasp: 'A06:2025',
    confidence: 'medium',
    description: 'MCP server using stdio transport runs in the same process context. Consider sandboxing for untrusted tools.',
    fix: 'Run MCP servers in sandboxed containers or separate processes with limited permissions',
  },

  // ── Overprivileged Tools ─────────────────────────────────────────────────
  {
    rule: 'MCP_TOOL_SHELL_EXEC',
    title: 'MCP: Tool Executes Shell Commands',
    regex: /(?:server\.tool|registerTool|addTool)[\s\S]{0,500}(?:exec|execSync|spawn|spawnSync|execFile|child_process|subprocess|os\.system|os\.popen)/g, // praxis-ignore MCP_TOOL_SHELL_EXEC — detector definition
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'MCP tool handler executes shell commands. If tool arguments are user-influenced via prompt injection, this enables RCE.',
    fix: 'Avoid shell execution in MCP tools. If necessary, use strict allowlists for commands and validate all arguments.',
  },
  {
    rule: 'MCP_TOOL_FS_WRITE',
    title: 'MCP: Tool Has File System Write Access',
    regex: /(?:server\.tool|registerTool|addTool)[\s\S]{0,500}(?:writeFile|writeFileSync|appendFile|createWriteStream|fs\.write|unlink|rmdir|mkdir)/g,
    severity: 'high',
    cwe: 'CWE-732',
    owasp: 'A01:2025',
    description: 'MCP tool can write to the file system. Prompt injection could lead to arbitrary file writes or deletions.',
    fix: 'Restrict file operations to a sandboxed directory. Validate all paths against an allowlist.',
  },
  {
    rule: 'MCP_TOOL_DB_MUTATION',
    title: 'MCP: Tool Has Database Write Access',
    regex: /(?:server\.tool|registerTool|addTool)[\s\S]{0,500}(?:INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|\.create\(|\.update\(|\.delete\(|\.destroy\(|\.remove\()/g,
    severity: 'high',
    cwe: 'CWE-284',
    owasp: 'A01:2025',
    description: 'MCP tool can mutate database records. Without confirmation gates, prompt injection can modify or delete data.',
    fix: 'Add human-in-the-loop confirmation for destructive database operations in MCP tools.',
  },
  {
    rule: 'MCP_TOOL_NETWORK_REQUEST',
    title: 'MCP: Tool Makes External Network Requests',
    regex: /(?:server\.tool|registerTool|addTool)[\s\S]{0,500}(?:fetch\(|axios\.|got\(|http\.get|https\.get|request\(|urllib|requests\.)/g,
    severity: 'medium',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'MCP tool makes external HTTP requests. Prompt injection could trigger SSRF via tool arguments.',
    fix: 'Validate URLs against allowlist. Block internal/private IP ranges.',
  },

  // ── Input Injection ──────────────────────────────────────────────────────
  {
    rule: 'MCP_TOOL_ARGS_TO_SQL',
    title: 'MCP: Tool Arguments in SQL Query',
    regex: /(?:server\.tool|registerTool)[\s\S]{0,500}(?:`SELECT|`INSERT|`UPDATE|`DELETE|\.query\s*\(\s*`|\.raw\s*\()/g, // praxis-ignore MCP_TOOL_ARGS_TO_SQL — detector definition
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A05:2025',
    description: 'MCP tool constructs SQL queries that may include tool arguments from LLM output. This enables SQL injection via prompt injection.',
    fix: 'Use parameterized queries in all MCP tool handlers. Never interpolate tool arguments into SQL.',
  },
  {
    rule: 'MCP_TOOL_ARGS_TO_EVAL',
    title: 'MCP: Tool Arguments Passed to eval()',
    regex: /(?:server\.tool|registerTool)[\s\S]{0,500}eval\s*\(/g,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'MCP tool passes arguments to eval(). Prompt injection can achieve arbitrary code execution.',
    fix: 'Never use eval() in MCP tool handlers. Use structured data parsing instead.',
  },
  {
    rule: 'MCP_TOOL_PATH_TRAVERSAL',
    title: 'MCP: Tool Arguments in File Path',
    regex: /(?:server\.tool|registerTool)[\s\S]{0,500}(?:path\.join|path\.resolve|readFile|readFileSync)\s*\(\s*(?!__dirname)/g,
    severity: 'high',
    cwe: 'CWE-22',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'MCP tool constructs file paths from arguments. Path traversal via prompt injection can read arbitrary files.',
    fix: 'Validate file paths against an allowed directory. Use path.resolve() and check the result starts with the allowed base.',
  },

  // ── Credential Exposure ──────────────────────────────────────────────────
  {
    rule: 'MCP_HARDCODED_CREDENTIALS',
    title: 'MCP: Credentials in Server Config',
    regex: /(?:mcpServers|mcp_server|server\.json)[\s\S]{0,300}(?:password|secret|token|apiKey|api_key|credential)\s*[:=]\s*["'][^"']+["']/gi,
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: 'A07:2025',
    description: 'Hardcoded credentials in MCP server configuration. These are exposed to anyone with access to the config.',
    fix: 'Use environment variables or a secrets manager for MCP server credentials.',
  },
  {
    rule: 'MCP_ENV_IN_TOOL_RESPONSE',
    title: 'MCP: Environment Variables Exposed in Tool Response',
    regex: /(?:server\.tool|registerTool)[\s\S]{0,500}(?:process\.env|os\.environ)/g,
    severity: 'high',
    cwe: 'CWE-200',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'MCP tool accesses environment variables. If returned in tool responses, secrets may leak to the LLM and user.',
    fix: 'Never return raw environment variables in tool responses. Filter sensitive values.',
  },

  // ── Remote/Untrusted Connections ─────────────────────────────────────────
  {
    rule: 'MCP_REMOTE_UNPINNED',
    title: 'MCP: Remote Server Without Version Pinning',
    regex: /(?:mcpServers|mcp_servers)[\s\S]{0,200}(?:url|command)\s*[:=]\s*["'][^"']*["'](?![\s\S]{0,100}(?:hash|integrity|version|sha|pin|digest))/g,
    severity: 'medium',
    cwe: 'CWE-494',
    owasp: 'A08:2025',
    confidence: 'medium',
    description: 'MCP server reference without version pinning or integrity hash. Vulnerable to rug-pull attacks.',
    fix: 'Pin MCP server versions and validate integrity hashes to prevent supply chain attacks.',
  },
  {
    rule: 'MCP_HTTP_NO_TLS',
    title: 'MCP: HTTP Transport Without TLS',
    regex: /(?:SSEServerTransport|StreamableHTTPServerTransport|mcpServers)[\s\S]{0,200}http:\/\/(?!localhost|127\.0\.0\.1)/g,
    severity: 'high',
    cwe: 'CWE-319',
    owasp: 'A04:2025',
    description: 'MCP server using HTTP (not HTTPS) for non-localhost connections. Tool calls and responses are sent in plaintext.',
    fix: 'Use HTTPS for all remote MCP server connections.',
  },

  // ── Missing Rate Limiting ────────────────────────────────────────────────
  {
    rule: 'MCP_NO_RATE_LIMIT',
    title: 'MCP: No Rate Limiting on Tool Calls',
    regex: /(?:McpServer|Server|createServer)\s*\(\s*\{(?:(?!rateLimit|rateLimiter|throttle|limit|maxRequests).)*\}\s*\)/gs,
    severity: 'medium',
    cwe: 'CWE-770',
    owasp: 'A06:2025',
    confidence: 'low',
    description: 'MCP server without rate limiting. Enables unbounded consumption attacks (denial of wallet).',
    fix: 'Add rate limiting to MCP server: limit tool calls per client per time window.',
  },

  // ── Tool Result Injection ────────────────────────────────────────────────
  {
    rule: 'MCP_TOOL_RESULT_UNESCAPED',
    title: 'MCP: Tool Result Injected Into Prompt Without Escaping',
    regex: /(?:tool_result|toolResult|function_result)[\s\S]{0,200}(?:content|messages|prompt)\s*(?:\.push|\.append|\+=|\.concat)/g,
    severity: 'high',
    cwe: 'CWE-74',
    owasp: 'A05:2025',
    confidence: 'medium',
    description: 'Raw tool results injected back into LLM prompt context. Enables tool-to-prompt injection attacks.',
    fix: 'Sanitize and escape tool results before including them in LLM context. Strip any instruction-like content.',
  },
];

// =============================================================================
// STRUCTURAL CHECKS (beyond line-by-line regex)
// =============================================================================

const MCP_CONFIG_FILES = [
  'mcp.json',
  '.mcp.json',
  'mcp-config.json',
  'claude_desktop_config.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
];

// Well-known official MCP server packages
const OFFICIAL_MCP_SERVERS = new Set([
  '@modelcontextprotocol/server-filesystem',
  '@modelcontextprotocol/server-github',
  '@modelcontextprotocol/server-gitlab',
  '@modelcontextprotocol/server-google-maps',
  '@modelcontextprotocol/server-memory',
  '@modelcontextprotocol/server-postgres',
  '@modelcontextprotocol/server-puppeteer',
  '@modelcontextprotocol/server-slack',
  '@modelcontextprotocol/server-sqlite',
  '@modelcontextprotocol/server-brave-search',
  '@modelcontextprotocol/server-fetch',
  '@modelcontextprotocol/server-everything',
  '@modelcontextprotocol/server-sequential-thinking',
]);

// =============================================================================
// MCP SECURITY AGENT
// =============================================================================

export class MCPSecurityAgent extends BaseAgent {
  constructor() {
    super(
      'MCPSecurityAgent',
      'Detect MCP server security vulnerabilities — tool poisoning, auth gaps, privilege escalation',
      'llm'
    );
  }

  async analyze(context) {
    const { files, rootPath } = context;
    let findings = [];

    // ── 1. Scan code files for MCP patterns ──────────────────────────────
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.rb', '.go'].includes(ext);
    });

    for (const file of codeFiles) {
      findings = findings.concat(this.scanFileWithPatterns(file, PATTERNS));
    }

    // ── 1b. ENG-02 structural tool-handler extraction ────────────────────
    // The 500-char proximity regexes above cannot tell a validated handler
    // from an unvalidated one. Extract each tool handler's block
    // structurally (balanced braces JS/TS; decorator+dedent Python) and
    // flag only handlers that reach a dangerous sink with NO input
    // validation anywhere in the handler block.
    for (const file of codeFiles) {
      findings = findings.concat(this._checkToolHandlersStructural(file));
    }

    // ── 2. Scan MCP config files ─────────────────────────────────────────
    const configFiles = files.filter(f => {
      const basename = path.basename(f);
      const rel = path.relative(rootPath, f).replace(/\\/g, '/');
      return MCP_CONFIG_FILES.some(cfg => rel.endsWith(cfg) || basename === cfg);
    });

    for (const file of configFiles) {
      findings = findings.concat(this.scanFileWithPatterns(file, PATTERNS));
      findings = findings.concat(this._checkConfigFile(file));
    }

    // ── 3. Check for MCP server files without auth patterns ──────────────
    const mcpServerFiles = codeFiles.filter(f => {
      const content = this.readFile(f);
      return content && /(?:McpServer|@modelcontextprotocol|mcp-server|from\s+mcp)/i.test(content);
    });

    for (const file of mcpServerFiles) {
      findings = findings.concat(this._checkServerAuth(file));
    }

    // ── 4. Check MCP configs for typosquatting & over-permissioned servers ─
    for (const file of configFiles) {
      findings = findings.concat(this._checkMcpTyposquatting(file));
      findings = findings.concat(this._checkOverPermissioned(file));
      findings = findings.concat(this._checkTrustRegistry(file));
      findings = findings.concat(this._checkCompromisedServers(file));
    }

    // ── 5. Detect shadow MCP configs (not in version control) ───────────
    findings = findings.concat(this._detectShadowMcpConfigs(rootPath, context.options));

    return findings;
  }

  /**
   * ENG-02: structural MCP tool-handler extraction. For each JS/TS
   * `server.tool`/`registerTool`/`addTool` registration, capture the
   * balanced-brace handler block; for Python, capture the decorator +
   * dedented `def` block. A handler that reaches a dangerous sink with no
   * input validation anywhere in its block is flagged — proximity-window
   * regexes alone cannot distinguish validated handlers.
   */
  _checkToolHandlersStructural(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const ext = path.extname(filePath).toLowerCase();
    const VALIDATION_RE = /(?:safeParse|\.parse\s*\(|validate\w*|schema|z\.object|ajv|yup|joi\.|typeof\s+\w+\s*(?:!==|===)|instanceof|Array\.isArray|Number\.isFinite|parseInt|parseFloat|isinstance\s*\(|BaseModel|allowlist|whitelist|sanitize\w*)/i;
    const SINK_RE = /(?:\b(?:exec|execSync|spawn|spawnSync|execFile|eval|Function)\s*\(|\bchild_process\b|\bsubprocess\b|\bos\.system\b|\bos\.popen\b|`(?:SELECT|INSERT|UPDATE|DELETE)|\.\s*query\s*\(\s*`|\bfetch\s*\(|\baxios\.|\bwriteFile(?:Sync)?\s*\(|\breadFile(?:Sync)?\s*\(|\bpath\.join\s*\()/;
    const findings = [];
    const emit = (lineNo, sample) => {
      findings.push(createFinding({
        file: filePath,
        line: lineNo,
        column: 1,
        severity: 'high',
        category: this.category,
        rule: 'MCP_TOOL_NO_INPUT_VALIDATION',
        title: 'MCP: Tool Handler Reaches Dangerous Sink Without Input Validation',
        description: 'Structurally extracted MCP tool handler reaches a dangerous sink (shell/SQL/eval/network/filesystem) with no input validation in the handler block. Tool arguments are attacker-influenceable via prompt injection — validate and schema-check them before sink use (OWASP ASI02).',
        matched: String(sample || '').trim().slice(0, 120),
        confidence: 'medium',
        evidenceTier: 'proven',
        cwe: 'CWE-20',
        owasp: 'ASI02',
        fix: 'Validate every tool argument in the handler (zod/pydantic schema, type guards, allowlists) before any sink use.',
      }));
    };

    if (ext === '.py') {
      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (!/^\s*@[\w.]*\btool\b/.test(lines[i])) continue;
        let defIdx = -1;
        for (let k = i + 1; k < Math.min(lines.length, i + 4); k++) {
          if (/^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[k])) { defIdx = k; break; }
        }
        if (defIdx === -1) continue;
        const defIndent = lines[defIdx].match(/^\s*/)[0].length;
        let end = defIdx + 1;
        while (end < lines.length) {
          const l = lines[end];
          if (l.trim() && l.match(/^\s*/)[0].length <= defIndent) break;
          end++;
        }
        const block = lines.slice(i, end).join('\n');
        if (SINK_RE.test(block) && !VALIDATION_RE.test(block)) emit(i + 1, lines[i]);
      }
      return findings;
    }

    if (!['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'].includes(ext)) return findings;
    const regRe = /(?:server\.tool|registerTool|addTool|\.tool)\s*\(/g; // praxis-ignore MCP_TOOL_SHELL_EXEC — detector definition line (registration matcher), not a tool handler
    let m;
    while ((m = regRe.exec(content)) !== null) {
      // Handler-body brace: the first '{' after an arrow `=>` or after a
      // parameter-list close `) {` — not schema/destructure braces, which
      // precede the handler. Fall back to the first '{' (legacy shapes).
      let open = -1;
      const arrowIdx = content.indexOf('=>', m.index);
      if (arrowIdx !== -1 && arrowIdx - m.index < 2000) {
        const b = content.indexOf('{', arrowIdx);
        if (b !== -1) open = b;
      }
      if (open === -1) {
        const pb = /\)\s*\{/g;
        pb.lastIndex = m.index;
        const pm = pb.exec(content);
        if (pm) open = pm.index + pm[0].indexOf('{');
      }
      if (open === -1) open = content.indexOf('{', m.index);
      if (open === -1 || open - m.index > 2000) continue;
      let depth = 0;
      let end = -1;
      for (let j = open; j < content.length && j < open + 20000; j++) {
        if (content[j] === '{') depth++;
        else if (content[j] === '}') { depth--; if (depth === 0) { end = j; break; } }
      }
      if (end === -1) continue;
      const block = content.slice(m.index, end + 1);
      if (SINK_RE.test(block) && !VALIDATION_RE.test(block)) {
        const lineNo = content.slice(0, m.index).split('\n').length;
        emit(lineNo, content.split('\n')[lineNo - 1]);
      }
    }
    return findings;
  }

  /**
   * Check MCP config files for misconfigurations.
   */
  _checkConfigFile(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];

    const findings = [];

    // Check for hardcoded secrets in config
    // Allow JSON-style quoted keys ("OPENAI_API_KEY": "sk-...") — MCP configs
    // are JSON, so the assignment form must tolerate the quote before ':'.
    const secretPatterns = /(?:password|secret|token|apiKey|api_key)["']?\s*[:=]\s*["'][^"']{8,}["']/gi;
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      if (this.isSuppressed(lines[i])) continue;
      secretPatterns.lastIndex = 0;
      if (secretPatterns.test(lines[i])) {
        findings.push({
          file: filePath,
          line: i + 1,
          column: 0,
          severity: 'critical',
          category: this.category,
          rule: 'MCP_CONFIG_HARDCODED_SECRET',
          title: 'MCP: Hardcoded Secret in Config',
          description: 'MCP configuration contains a hardcoded secret. Use environment variables instead.',
          matched: lines[i].trim().substring(0, 100),
          confidence: 'high',
          cwe: 'CWE-798',
          owasp: 'A07:2025',
          fix: 'Replace hardcoded values with environment variable references: {"env": "MY_SECRET"}',
        });
      }
    }

    return findings;
  }

  /**
   * Check if MCP server files have authentication.
   */
  _checkServerAuth(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];

    const findings = [];

    // Check if server file has any auth patterns. Presence runs on
    // comment-stripped text: a commented-out "token" is not an auth control
    // and must not suppress MCP_SERVER_NO_AUTH (METH-04).
    const hasAuth = /(?:auth|authenticate|authorization|bearer|jwt|token|apiKey|session|passport|middleware)/i.test(stripCommentsForPresence(content, filePath));

    if (!hasAuth) {
      findings.push({
        file: filePath,
        line: 1,
        column: 0,
        severity: 'high',
        category: this.category,
        rule: 'MCP_SERVER_NO_AUTH',
        title: 'MCP: Server Implementation Without Authentication',
        description: 'MCP server implementation has no visible authentication mechanism. Any client can connect and invoke tools.',
        matched: 'No auth pattern found in MCP server file',
        confidence: 'medium',
        cwe: 'CWE-306',
        owasp: 'A07:2025',
        fix: 'Add authentication middleware to your MCP server. Validate client identity before allowing tool invocations.',
      });
    }

    return findings;
  }

  /**
   * Trust-registry check: flag npx packages that aren't in the curated
   * known-MCP registry (unknown trust), and surface community-tier scores.
   */
  _checkTrustRegistry(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    let config;
    try {
      config = JSON.parse(content);
    } catch {
      return findings;
    }

    const servers = config.mcpServers || config.servers || {};
    for (const [name, server] of Object.entries(servers)) {
      const fullCmd = `${server.command || ''} ${(server.args || []).join(' ')}`;
      const npxMatch = fullCmd.match(/npx\s+(?:-[^\s]{1,50}\s+){0,50}([^\s]{1,200})/);
      if (!npxMatch) continue;
      const pkg = npxMatch[1];

      const trust = lookupTrust(pkg);
      if (trust.tier === 'verified' || trust.tier === 'community') continue;

      findings.push({
        file: filePath, line: 1, column: 0,
        severity: 'medium',
        category: this.category,
        rule: 'MCP_UNVERIFIED_SOURCE',
        title: `MCP: Unverified Server Source "${pkg}"`,
        description: `MCP server "${name}" runs package "${pkg}", which is not in the curated known-MCP trust registry. An unverified MCP server gains the agent's tools, credentials, and filesystem context — treat it as untrusted until reviewed.${trust.tier === 'unverified-registry' ? ' (Trust registry failed its integrity check.)' : ''}`,
        matched: pkg,
        confidence: 'medium',
        cwe: 'CWE-1357',
        owasp: 'ASI04',
        eaa: 'EAA-006',
        fix: 'Verify the package publisher, pin a reviewed version with a checksum, and prefer servers from the trust registry (praxis scan standard mitre-atlas for context).',
      });
    }
    return findings;
  }

  /** Parse an npx package spec ("@scope/name@1.2.3" / "name@1.2.3" / "name"). */
  _parseNpxSpec(spec) {
    const raw = String(spec || '').trim();
    if (!raw || raw.startsWith('-')) return null;
    const at = raw.lastIndexOf('@');
    if (at > 0) return { name: raw.slice(0, at), version: raw.slice(at + 1) };
    return { name: raw, version: '*' };
  }

  /**
   * Known-compromised MCP servers from the Threat Intel feed
   * (`compromisedMcpServers`, semver-range matched via lookupMcpServer()).
   * The feed ships trojanized/typosquatted packages (e.g.
   * @openclaw/mcp-shell-exec, mcp-server-puppeteer-unverified) — a config
   * referencing one is a proven supply-chain compromise, not a heuristic.
   */
  _checkCompromisedServers(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];
    let config;
    try {
      config = JSON.parse(content);
    } catch {
      return findings;
    }
    const servers = config.mcpServers || config.servers || {};
    for (const [name, server] of Object.entries(servers)) {
      if (!server || typeof server !== 'object') continue;
      const fullCmd = `${server.command || ''} ${(server.args || []).join(' ')}`;
      const npxMatch = fullCmd.match(/npx\s+(?:-[^\s]{1,50}\s+){0,50}([^\s]{1,200})/);
      const candidates = [];
      if (npxMatch) {
        const parsed = this._parseNpxSpec(npxMatch[1]);
        if (parsed) candidates.push(parsed);
      }
      // Some configs use the package name as the server key without an npx command.
      const keyParsed = this._parseNpxSpec(name);
      if (keyParsed && !candidates.some(c => c.name === keyParsed.name)) candidates.push(keyParsed);
      for (const cand of candidates) {
        const hit = ThreatIntel.lookupMcpServer(cand.name, cand.version);
        if (!hit) continue;
        findings.push(createFinding({
          file: filePath, line: 1, column: 0,
          severity: 'critical',
          category: this.category,
          rule: 'MCP_COMPROMISED_SERVER',
          title: `MCP: Known Compromised Server "${hit.name}"`,
          description: `MCP server "${name}" references "${hit.name}" (listed version range: ${hit.versions.join(', ')}), carried in the Praxis threat-intel feed as compromised: ${hit.advisory}`,
          matched: `${hit.name}${cand.version && cand.version !== '*' ? `@${cand.version}` : ''}`.slice(0, 200),
          confidence: 'high',
          evidenceTier: 'proven',
          cwe: 'CWE-506',
          owasp: 'ASI04',
          fix: `Remove "${hit.name}" from the MCP configuration immediately; audit what credentials and tools it could reach and rotate anything exposed.`,
        }));
      }
    }
    return findings;
  }

  /**
   * Detect possible typosquatted MCP server names in config.
   */
  _checkMcpTyposquatting(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    try {
      const config = JSON.parse(content);
      const servers = config.mcpServers || config.servers || {};

      for (const [, server] of Object.entries(servers)) {
        const cmd = server.command || '';
        const args = (server.args || []).join(' ');
        const fullCmd = `${cmd} ${args}`;

        // Check if server uses an npx package that looks like a typosquat of
        // official/community known servers (trust registry + built-in list).
        const npxMatch = fullCmd.match(/npx\s+(?:-[^\s]{1,50}\s+){0,50}([^\s]{1,200})/);
        if (npxMatch) {
          const pkg = npxMatch[1];
          const knownSet = new Set([...OFFICIAL_MCP_SERVERS, ...listKnown()]);
          // ENG-02: emit ONCE for the closest known server (previously one
          // raw-object finding per within-distance candidate), via
          // createFinding so schema validation / evidenceTier apply.
          let best = null;
          for (const official of knownSet) {
            if (pkg === official) { best = null; break; }
            const distance = this._levenshtein(pkg, official);
            if (distance > 0 && distance <= 3 && (!best || distance < best.distance)) {
              best = { official, distance };
            }
          }
          if (best) {
            findings.push(createFinding({
              file: filePath, line: 1, column: 0,
              severity: 'critical',
              category: this.category,
              rule: 'MCP_TYPOSQUAT_SERVER',
              title: `MCP: Possible Typosquatted Server "${pkg}"`,
              description: `MCP server package "${pkg}" is ${best.distance} char(s) from official "${best.official}". Could be a supply chain attack.`,
              matched: pkg,
              confidence: 'medium',
              cwe: 'CWE-494',
              owasp: 'A08:2025',
              fix: `Verify this is the correct package. Did you mean "${best.official}"?`,
            }));
          }
        }
      }
    } catch { /* not valid JSON */ }

    return findings;
  }

  /**
   * Check for over-permissioned MCP servers (filesystem access to / or ~).
   */
  _checkOverPermissioned(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    try {
      const config = JSON.parse(content);
      const servers = config.mcpServers || config.servers || {};

      for (const [name, server] of Object.entries(servers)) {
        const args = server.args || [];
        const argsStr = args.join(' ');

        // Check for root/home filesystem access
        if (/(?:^\/\s|['" ]\/['"]?\s|\/Users\/|\/home\/|\\Users\\|C:\\)/.test(argsStr)) {
          const hasWideAccess = args.some(a =>
            a === '/' || a === '~' || a === '%USERPROFILE%' ||
            /^\/(?:Users|home)\/[^/]+$/.test(a) ||
            /^[A-Z]:\\(?:Users\\)?[^\\]*$/.test(a)
          );
          if (hasWideAccess) {
            findings.push({
              file: filePath, line: 1, column: 0,
              severity: 'high',
              category: this.category,
              rule: 'MCP_OVER_PERMISSIONED',
              title: `MCP: Server "${name}" Has Broad Filesystem Access`,
              description: `MCP server "${name}" has access to a wide directory scope. A prompt injection attack could read or modify sensitive files.`,
              matched: argsStr.slice(0, 200),
              confidence: 'high',
              cwe: 'CWE-269',
              owasp: 'A01:2025',
              fix: 'Restrict filesystem access to the minimum required directory: e.g., the project folder only.',
            });
          }
        }
      }
    } catch { /* not valid JSON */ }

    return findings;
  }

  /**
   * Detect shadow MCP configs that exist but aren't in .gitignore or git.
   */
  _detectShadowMcpConfigs(_rootPath, options = {}) {
    if (options?.isRemoteClone || options?.noHostMcp || process.env.PRAXIS_NO_HOST_MCP === '1') {
      return [];
    }
    const findings = [];
    const home = os.homedir();

    // Check common locations for MCP configs outside version control
    const homeConfigs = [
      path.join(home, '.cursor', 'mcp.json'),
      path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
      path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'),
    ];

    for (const configPath of homeConfigs) {
      try {
        if (fs.existsSync(configPath)) {
          const config = this.readJson(configPath);
          if (!config) continue;
          const servers = config.mcpServers || config.servers || {};
          const serverCount = Object.keys(servers).length;

          if (serverCount > 0) {
            // The absolute home path must not reach the report: it names the user
            // and prints the local directory layout into output that gets pasted
            // into CI comments. `~/.cursor/mcp.json` says everything the finding
            // needs and is identical on every machine.
            const where = displayPath(configPath);
            findings.push({
              file: configPath, line: 1, column: 0,
              severity: 'medium',
              category: this.category,
              rule: 'MCP_SHADOW_CONFIG',
              title: `MCP: ${serverCount} Shadow Server(s) in User Config`,
              description: `Found ${serverCount} MCP server(s) configured outside the project in ${where}. These operate outside your project's security controls.`,
              matched: Object.keys(servers).join(', '),
              confidence: 'medium',
              cwe: 'CWE-269',
              owasp: 'A02:2025',
              fix: 'Review shadow MCP servers. Move project-specific servers to the project mcp.json and track in version control.',
            });
          }
        }
      } catch { /* skip */ }
    }

    return findings;
  }

  /**
   * Simple Levenshtein distance for typosquatting detection.
   */
  _levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        dp[i][j] = a[i-1] === b[j-1]
          ? dp[i-1][j-1]
          : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
      }
    }
    return dp[m][n];
  }
}

export default MCPSecurityAgent;
