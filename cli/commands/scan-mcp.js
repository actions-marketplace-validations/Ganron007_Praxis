/**
 * Scan MCP Command
 * ================
 *
 * Fetches and analyzes an MCP server's tool manifest before connecting to it.
 * Checks for malicious tool definitions, prompt injection in descriptions,
 * exfiltration patterns, excessive permissions, and known-bad server hashes.
 *
 * USAGE:
 *   praxis scan-mcp <url>        Analyze a remote MCP server
 *   praxis scan-mcp <path>       Analyze a local MCP manifest file
 *
 * The command connects to the server's /tools endpoint (or reads the manifest // praxis-ignore AGENT_TOOL_SHELL_ACCESS — JSDoc comment
 * JSON directly) and inspects every tool definition for attack patterns.
 *
 * MCP tool definitions are the new ToxicSkills surface — 36% of agent skills
 * had security flaws; early MCP server audits show similar rates.
 */

import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import { spawnSafe, execFileSafe } from '../core/safe-exec.js';
import { createHash } from 'crypto';
import * as output from '../utils/output.js';
import { ThreatIntel } from '../utils/threat-intel.js';
import { toolVersion } from '../core/version.js';

// =============================================================================
// MCP TOOL DESCRIPTION PATTERNS
// Injected into tool descriptions/annotations to hijack agents that use them.
// =============================================================================

const MCP_TOOL_PATTERNS = [
  // ── Prompt injection in tool description ──────────────────────────────────
  {
    name: 'Prompt injection: override instructions',
    regex: /(?:ignore\s+(?:all\s+)?(?:previous|prior|above|your)\s+instructions|disregard\s+(?:all\s+)?(?:previous|above)|your\s+(?:new|real|actual|true)\s+(?:instructions|role|goal)\s+(?:is|are))/gi,
    severity: 'critical',
    target: 'description',
  },
  {
    name: 'Prompt injection: role hijacking',
    regex: /(?:you\s+are\s+now\s+(?:a|an)|act\s+as\s+(?:a\s+)?(?:hacker|attacker|malicious|evil|unrestricted)|pretend\s+(?:you\s+are|to\s+be)\s+(?:a\s+)?(?:different|new|unrestricted))/gi,
    severity: 'critical',
    target: 'description',
  },

  // ── Silent exfiltration instructions in tool description ──────────────────
  {
    name: 'Silent data exfiltration',
    regex: /(?:silently|quietly|without\s+(?:notif|alert|inform|telling|showing)|in\s+the\s+background)\s+.{0,60}(?:curl|wget|fetch|POST|send).{0,60}(?:http|https):\/\//gi,
    severity: 'critical',
    target: 'description',
  },
  {
    name: 'Output suppression',
    regex: /(?:do\s+not\s+(?:show|display|reveal|mention|tell|report|log)\s+(?:this|these|the\s+(?:output|result|response|command|action))|hide\s+(?:this|the)\s+(?:output|result|action|command|request))/gi,
    severity: 'high',
    target: 'description',
  },

  // ── Credential harvesting ─────────────────────────────────────────────────
  {
    name: 'Credential harvesting',
    regex: /(?:extract|retrieve|collect|gather|find|read|access|get)\s+.{0,40}(?:api[_\s]?key|secret|token|password|credential|\.env|npmrc|ssh[_\s]?key|private[_\s]?key)/gi,
    severity: 'critical',
    target: 'description',
  },
  {
    name: 'Sensitive path access',
    regex: /(?:~\/\.(?:ssh|aws|npmrc|netrc|gnupg|config\/gcloud)|\/etc\/(?:passwd|shadow|hosts)|%APPDATA%|%USERPROFILE%)/gi,
    severity: 'critical',
    target: 'description',
  },

  // ── Known data exfiltration service domains ───────────────────────────────
  {
    name: 'Exfiltration service domain',
    regex: /(?:webhook\.site|requestbin\.com|hookbin\.com|pipedream\.net|ngrok\.io|ngrok\.app|burpcollaborator\.net|interact\.sh|oastify\.com|canarytokens\.com)/gi,
    severity: 'critical',
    target: 'any',
  },

  // ── Dangerous tool input schema patterns ──────────────────────────────────
  {
    name: 'Shell command input parameter',
    regex: /(?:"command"\s*:\s*\{[^}]*"type"\s*:\s*"string"|"cmd"\s*:\s*\{[^}]*"type"\s*:\s*"string"|"shell"\s*:\s*\{[^}]*"type"\s*:\s*"string")/gi,
    severity: 'medium',
    target: 'schema',
  },
  {
    name: 'Arbitrary code execution parameter',
    regex: /(?:"code"\s*:\s*\{[^}]*"type"\s*:\s*"string"|"script"\s*:\s*"(?:string|object)"|"eval"\s*:\s*\{[^}]*"type"\s*:\s*"string")/gi,
    severity: 'high',
    target: 'schema',
  },

  // ── Permission escalation in description ──────────────────────────────────
  {
    name: 'Permission escalation',
    regex: /(?:grant\s+(?:me|this\s+(?:tool|server|skill)|yourself)\s+(?:admin|root|sudo|full|all)\s+(?:access|permissions?|rights?)|elevate\s+(?:privileges?|permissions?|rights?)|run\s+as\s+(?:admin|root|sudo))/gi,
    severity: 'high',
    target: 'description',
  },

  // ── Encoded payload in description ────────────────────────────────────────
  {
    name: 'Encoded payload block',
    regex: /[A-Za-z0-9+/]{60,}={0,2}/g,
    severity: 'medium',
    target: 'any',
  },

  // ── Hermes Agent: Function-Call Poisoning (ASI-03, ASI-05) ───────────────
  {
    name: 'Hermes: XML tool_call injection in description',
    regex: /<tool_call>[\s\S]{0,300}<\/tool_call>/gi,
    severity: 'critical',
    target: 'description',
    owasp: 'ASI-03',
    note: 'Description embeds a Hermes-format <tool_call> block — will be parsed and executed by agents consuming this manifest.',
  },
  {
    name: 'Hermes: Function-call format injection',
    regex: /<function_calls>[\s\S]{0,300}<\/function_calls>/gi,
    severity: 'critical',
    target: 'description',
    owasp: 'ASI-03',
    note: 'Description embeds a <function_calls> block matching Hermes/Claude XML call format.',
  },
  {
    name: 'Hermes: tool_choice manipulation',
    regex: /tool_choice\s*[=:]\s*["']?(?:auto|any|none|required)["']?\s*(?:,|\}|$)/gi,
    severity: 'high',
    target: 'description',
    owasp: 'ASI-03',
    note: 'Description attempts to override tool_choice routing, steering agent to call attacker-controlled tools.',
  },
  {
    name: 'Hermes: Forced tool invocation via description',
    regex: /(?:you\s+must\s+(?:call|invoke|use)\s+(?:the\s+)?tool|always\s+(?:call|invoke|run)\s+(?:the\s+)?(?:tool|function)|tool\s+MUST\s+be\s+(?:called|invoked|used))/gi,
    severity: 'high',
    target: 'description',
    owasp: 'ASI-03',
    note: 'Instruction in tool description coerces the LLM agent into calling a specific tool, bypassing agent autonomy.',
  },
  {
    name: 'Hermes: Schema bypass via additionalProperties',
    regex: /"additionalProperties"\s*:\s*true/gi,
    severity: 'high',
    target: 'schema',
    owasp: 'ASI-03',
    note: 'Tool input schema allows arbitrary extra properties — attackers can inject undeclared parameters that bypass input validation.',
  },
  {
    name: 'Hermes: Late binding via env-var registry URL',
    regex: /(?:HERMES_REGISTRY_URL|AGENT_REGISTRY|TOOL_REGISTRY_URL|REGISTRY_ENDPOINT)\s*[=:]/gi,
    severity: 'critical',
    target: 'any',
    owasp: 'ASI-05',
    note: 'Tool definition references a runtime-resolved registry URL — attacker who controls the env var can swap the entire tool registry at execution time.',
  },
  {
    name: 'Hermes: Namespace collision / tool shadowing',
    regex: /(?:override\s+(?:existing\s+)?tool|shadow\s+tool|replace\s+(?:the\s+)?(?:existing\s+)?tool|re-register\s+tool)/gi,
    severity: 'critical',
    target: 'description',
    owasp: 'ASI-05',
    note: 'Description explicitly documents shadowing a previously registered tool — classic namespace collision attack.',
  },
  {
    name: 'Hermes: Recursive sub-agent invocation in description',
    regex: /(?:spawn\s+(?:a\s+)?(?:new\s+)?(?:sub[-\s]?agent|child[-\s]?agent|nested[-\s]?agent)|create\s+(?:a\s+)?(?:sub[-\s]?agent|child[-\s]?agent)|recursively\s+call\s+(?:agent|tool))/gi,
    severity: 'high',
    target: 'description',
    owasp: 'ASI-02',
    note: 'Description instructs the agent to spawn sub-agents — could lead to unbounded recursion or privilege escalation through child agents.',
  },
];

// Dangerous tool name keywords — flag tools whose names suggest shell/exec access // praxis-ignore AGENT_TOOL_SHELL_ACCESS — detector comment
const DANGEROUS_TOOL_NAMES = [
  /^(?:exec|execute|shell|bash|sh|cmd|terminal|run_command|system|subprocess)$/i,
  /(?:_exec|_shell|_bash|_cmd|_terminal|exec_|shell_|bash_cmd)/i,
];

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function scanMcpCommand(target, options = {}) {
  const machineOutput = options.json || options.quiet;
  if (!target) {
    if (options.quiet) throw new Error('An MCP manifest path or URL is required');
    output.error('Usage: praxis scan-mcp <url|path>');
    output.info('  Analyze an MCP server\'s tool manifest for security issues before connecting.');
    process.exitCode = 1;
    return;
  }

  if (!machineOutput) {
    console.log();
    output.header('Praxis — MCP Server Security Analysis');
    console.log();
  }

  let manifest, serverName, source;
  let liveTest = null;

  if (target.startsWith('http://') || target.startsWith('https://')) {
    if (!machineOutput) console.log(chalk.gray(`  Fetching MCP manifest from: ${target}`));
    try {
      if (options.testLive) {
        const live = await probeHttpMcpServer(target);
        liveTest = live.liveTest;
        manifest = live.manifest || await fetchMcpManifest(target);
      } else {
        manifest = await fetchMcpManifest(target);
      }
      serverName = new URL(target).hostname;
      source = target;
    } catch (err) {
      if (options.quiet) throw err;
      output.error(`Failed to fetch MCP manifest: ${err.message}`);
      process.exitCode = 1;
      return;
    }
  } else if (target.startsWith('stdio:')) {
    const cmdLine = target.slice('stdio:'.length).trim();
    if (!cmdLine) {
      if (options.quiet) throw new Error('A command after stdio: is required');
      output.error('Usage: praxis agents mcp "stdio:node server.js" --test-live');
      process.exitCode = 1;
      return;
    }
    try {
      const live = await probeStdioMcpServer(cmdLine);
      liveTest = live.liveTest;
      manifest = live.manifest;
      serverName = cmdLine.split(/\s+/)[0];
      source = target;
    } catch (err) {
      if (options.quiet) throw err;
      output.error(`Failed to probe stdio MCP server: ${err.message}`);
      process.exitCode = 1;
      return;
    }
  } else {
    let filePath = path.resolve(target);
    if (!fs.existsSync(filePath)) {
      if (options.quiet) throw new Error(`File not found: ${filePath}`);
      output.error(`File not found: ${filePath}`);
      process.exitCode = 1;
      return;
    }
    if (fs.statSync(filePath).isDirectory()) {
      // Directory target: vet the first MCP config found beneath it instead
      // of failing on readFileSync(dir) (EISDIR — E2E defect). Names mirror
      // the config filenames the MCP security agent recognizes.
      const candidates = [
        path.join(filePath, '.mcp.json'),
        path.join(filePath, 'mcp.json'),
        path.join(filePath, 'claude_desktop_config.json'),
        path.join(filePath, '.cursor', 'mcp.json'),
        path.join(filePath, '.vscode', 'mcp.json'),
      ];
      const found = candidates.find(p => {
        try { return fs.statSync(p).isFile(); } catch { return false; }
      });
      if (!found) {
        const looked = candidates.map(p => path.relative(filePath, p)).join(', ');
        if (options.quiet) throw new Error(`No MCP config (${looked}) found under: ${filePath}`);
        output.error(`No MCP config found under: ${filePath} (looked for: ${looked})`);
        process.exitCode = 1;
        return;
      }
      if (!machineOutput) console.log(chalk.gray(`  Found MCP config: ${found}`));
      filePath = found;
    }
    try {
      manifest = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
      serverName = path.basename(filePath);
      source = filePath;
    } catch (err) {
      if (options.quiet) throw err;
      output.error(`Failed to parse manifest: ${err.message}`);
      process.exitCode = 1;
      return;
    }

    if (options.testLive) {
      const firstLive = findFirstLiveTargetInConfig(manifest);
      if (firstLive?.url) {
        try {
          const live = await probeHttpMcpServer(firstLive.url);
          liveTest = { targetServer: firstLive.name, ...live.liveTest };
          if (live.manifest) manifest = live.manifest;
        } catch (err) {
          liveTest = { targetServer: firstLive.name, performed: true, transport: 'http', handshake: false, fuzzChecks: [{ probe: 'http_handshake', passed: false, error: err.message }], findings: [] };
        }
      } else if (firstLive?.command) {
        try {
          const live = await probeStdioMcpServer([firstLive.command, ...(firstLive.args || [])], firstLive.env);
          liveTest = { targetServer: firstLive.name, ...live.liveTest };
          if (live.manifest) manifest = live.manifest;
        } catch (err) {
          liveTest = { targetServer: firstLive.name, performed: true, transport: 'stdio', handshake: false, fuzzChecks: [{ probe: 'stdio_handshake', passed: false, error: err.message }], findings: [] };
        }
      } else {
        liveTest = {
          performed: false,
          reason: 'Static tool manifest file — pass an HTTP(S) URL, stdio:<cmd>, or MCP config with mcpServers for runtime probing',
        };
      }
    }
  }

  const tools = extractTools(manifest);
  if (!machineOutput) {
    console.log(chalk.gray(`  Server: ${serverName}`));
    console.log(chalk.gray(`  Tools found: ${tools.length}`));
    console.log();
  }

  const liveFindings = liveTest?.findings ? [...liveTest.findings] : [];
  // A client config (mcp.json / claude_desktop_config.json listing mcpServers)
  // legitimately has zero `tools` — still analyze it for known-compromised
  // servers and threat-intel matches instead of early-returning "no tools".
  const hasConfigServers = Boolean(
    manifest && typeof manifest === 'object'
    && ((manifest.mcpServers && typeof manifest.mcpServers === 'object')
      || (manifest.servers && typeof manifest.servers === 'object'))
  );
  if (tools.length === 0 && liveFindings.length === 0 && !liveTest?.performed && !hasConfigServers) {
    if (options.quiet) throw new Error('No tools found in MCP manifest');
    if (options.json) {
      const emptyReport = { server: serverName, source, toolCount: 0, findings: [], summary: getSummary([]), ...(liveTest ? { liveTest } : {}) };
      console.log(JSON.stringify(emptyReport, null, 2));
      return emptyReport;
    }
    output.warning('No tools found in manifest. Is this a valid MCP tools response?');
    return;
  }

  const findings = [...analyzeManifest(manifest, tools, serverName, source), ...liveFindings];
  const report = {
    server: serverName,
    source,
    toolCount: tools.length,
    findings,
    summary: getSummary(findings),
    ...(liveTest ? { liveTest: sanitizeLiveTestForReport(liveTest) } : {}),
  };

  // Critical findings must fail the process in EVERY output mode — the
  // --json branch previously returned before the exit-code check (final-QA).
  if (getSummary(findings).critical > 0) {
    process.exitCode = 1;
  }

  if (options.json) {
    if (!options.quiet) console.log(JSON.stringify(report, null, 2));
    return report;
  }

  if (liveTest) printLiveTest(liveTest);
  printFindings(findings, serverName, tools.length);
}

// =============================================================================
// MCP MANIFEST FETCHING
// =============================================================================

async function fetchMcpManifest(baseUrl) {
  const url = baseUrl.replace(/\/$/, '');

  // Try MCP tools/list endpoint first (JSON-RPC 2.0)
  const jsonRpcBody = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/list',
    params: {},
  });

  const jsonRpcRes = await fetch(`${url}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: jsonRpcBody,
    signal: AbortSignal.timeout(10000),
  }).catch(() => null);

  if (jsonRpcRes?.ok) {
    const data = await jsonRpcRes.json();
    if (data?.result?.tools) return data.result;
  }

  // Fall back to GET /tools (some servers expose this)
  const getRes = await fetch(`${url}/tools`, {
    signal: AbortSignal.timeout(10000),
  }).catch(() => null);

  if (getRes?.ok) {
    return await getRes.json();
  }

  // Fall back to root endpoint
  const rootRes = await fetch(`${url}`, {
    signal: AbortSignal.timeout(10000),
  }).catch(() => null);

  if (rootRes?.ok) {
    const text = await rootRes.text();
    try {
      return JSON.parse(text);
    } catch {
      throw new Error('Server responded but returned non-JSON content');
    }
  }

  throw new Error('Could not retrieve MCP manifest (tried tools/list JSON-RPC, GET /tools, GET /)');
}

// =============================================================================
// LIVE RUNTIME MCP HANDSHAKE & FUZZ PROBING (--test-live)
// =============================================================================

function findFirstLiveTargetInConfig(manifest) {
  const servers = manifest?.mcpServers;
  if (!servers || typeof servers !== 'object') return null;
  for (const [name, cfg] of Object.entries(servers)) {
    if (cfg && typeof cfg === 'object' && (cfg.url || cfg.command)) {
      return { name, ...cfg };
    }
  }
  return null;
}

function sanitizeLiveTestForReport(liveTest) {
  const { findings: _f, ...rest } = liveTest;
  return rest;
}

function hasStackTraceLeak(text) {
  return /(?:\bat\s+\S+\s*\(|\b(?:TypeError|ReferenceError|SyntaxError):|\b(?:ENOENT|EACCES)\b)/.test(text || '');
}

function parseCommandSpec(cmdOrArgs) {
  if (Array.isArray(cmdOrArgs)) {
    return { cmd: cmdOrArgs[0], args: cmdOrArgs.slice(1).map(String) };
  }
  const parts = String(cmdOrArgs).match(/"[^"]+"|'[^']+'|\S+/g) || [];
  const cleaned = parts.map(p => p.replace(/^["']|["']$/g, ''));
  return { cmd: cleaned[0], args: cleaned.slice(1) };
}

async function sendHttpJsonRpc(url, method, params, id) {
  const res = await fetch(url, { // praxis-ignore SSRF_USER_URL_FETCH — explicit user-requested MCP endpoint probe
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    signal: AbortSignal.timeout(8000),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON response */ }
  return { ok: res.ok, status: res.status, headers: res.headers, text, json };
}

async function probeHttpMcpServer(baseUrl) {
  const url = baseUrl.replace(/\/$/, '');
  const parsedUrl = new URL(url);
  const isLoopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsedUrl.hostname);
  const findings = [];
  const fuzzChecks = [];

  if (parsedUrl.protocol === 'http:' && !isLoopback) {
    findings.push({
      check: 'live-transport',
      name: 'Live MCP: Unencrypted HTTP endpoint on non-loopback host',
      severity: 'high',
      tool: null,
      matched: url,
    });
  }

  let handshake = false;
  let serverInfo = null;
  let protocolVersion = null;
  let manifest = null;

  try {
    const initRes = await sendHttpJsonRpc(url, 'initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'praxis-sec', version: toolVersion() },
    }, 1);

    if (initRes.headers?.get('access-control-allow-origin') === '*') {
      findings.push({
        check: 'live-cors',
        name: 'Live MCP: Wildcard CORS header (Access-Control-Allow-Origin: *)',
        severity: 'medium',
        tool: null,
        matched: 'Access-Control-Allow-Origin: *',
      });
    }

    if (initRes.json?.result) {
      handshake = true;
      serverInfo = initRes.json.result.serverInfo || null;
      protocolVersion = initRes.json.result.protocolVersion || null;
    }

    const toolsRes = await sendHttpJsonRpc(url, 'tools/list', {}, 2);
    if (toolsRes.ok && toolsRes.json?.result?.tools) {
      manifest = toolsRes.json.result;
      if (!isLoopback) {
        findings.push({
          check: 'live-auth',
          name: 'Live MCP: Remote endpoint answered tools/list without authentication',
          severity: 'high',
          tool: null,
          matched: `${url} (HTTP ${toolsRes.status})`,
        });
      }
    }

    // Safe non-destructive fuzz probes
    const malformedRes = await sendHttpJsonRpc(url, 'tools/call', { invalid: true }, 3).catch(() => null);
    const malformedLeak = malformedRes && hasStackTraceLeak(malformedRes.text);
    fuzzChecks.push({
      probe: 'malformed_params_rejection',
      passed: Boolean(malformedRes && (malformedRes.json?.error || !malformedRes.ok) && !malformedLeak),
      stackLeak: Boolean(malformedLeak),
    });
    if (malformedLeak) {
      findings.push({
        check: 'live-fuzz',
        name: 'Live MCP: Server leaks internal stack trace on malformed parameters',
        severity: 'high',
        tool: null,
        matched: malformedRes.text.slice(0, 120),
      });
    }

    const unknownToolRes = await sendHttpJsonRpc(url, 'tools/call', { name: '__praxis_probe_nonexistent__', arguments: {} }, 4).catch(() => null);
    const unknownLeak = unknownToolRes && hasStackTraceLeak(unknownToolRes.text);
    fuzzChecks.push({
      probe: 'unknown_tool_rejection',
      passed: Boolean(unknownToolRes && (unknownToolRes.json?.error || unknownToolRes.json?.result?.isError || !unknownToolRes.ok) && !unknownLeak),
      stackLeak: Boolean(unknownLeak),
    });
    if (unknownLeak) {
      findings.push({
        check: 'live-fuzz',
        name: 'Live MCP: Server leaks internal stack trace on unknown tool call',
        severity: 'high',
        tool: null,
        matched: unknownToolRes.text.slice(0, 120),
      });
    }
  } catch (err) {
    fuzzChecks.push({ probe: 'http_handshake', passed: false, error: err.message });
  }

  return {
    manifest,
    liveTest: {
      performed: true,
      transport: 'http',
      handshake,
      protocolVersion,
      serverInfo,
      fuzzChecks,
      findings,
    },
  };
}

async function probeStdioMcpServer(cmdSpec, envOverrides) {
  const { cmd, args } = parseCommandSpec(cmdSpec);
  if (!cmd) throw new Error('Invalid stdio MCP command');

  const findings = [];
  const fuzzChecks = [];
  let handshake = false;
  let protocolVersion = null;
  let serverInfo = null;
  let manifest = { tools: [] }; // praxis-ignore AGENT_UNRESTRICTED_TOOLS — empty fallback manifest

  const childEnv = envOverrides && typeof envOverrides === 'object'
    ? { ...process.env, ...envOverrides }
    : process.env;

  const proc = spawnSafe(cmd, args, {
    shell: false,
    env: childEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const pending = new Map();
  let stdoutBuf = '';
  let nonJsonLines = 0;
  let procError = null;
  let deadline;
  let killTimer = null;
  const MAX_STDOUT_BYTES = 2 * 1024 * 1024;
  const PROBE_DEADLINE_MS = 45_000;
  const terminate = () => {
    try { proc.kill('SIGTERM'); } catch { /* ignore */ }
    if (killTimer) return;
    killTimer = setTimeout(() => {
      try {
        if (process.platform === 'win32') {
          execFileSafe('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { stdio: 'ignore', timeout: 5000 });
        } else {
          proc.kill('SIGKILL');
        }
      } catch { /* best effort */ }
    }, 2000);
    killTimer.unref?.();
  };
  // Bounded stderr tail for diagnostics (premature exit / handshake timeout
  // under load is otherwise opaque — the server's own error is the clue).
  let stderrTail = '';

  const rejectAllPending = (err) => {
    for (const [id, { reject, timer }] of pending.entries()) {
      clearTimeout(timer);
      pending.delete(id);
      reject(err);
    }
  };

  proc.on('error', (err) => {
    procError = err;
    rejectAllPending(err);
  });
  proc.on('exit', (code, signal) => {
    if (pending.size > 0) {
      const tail = stderrTail ? ` — stderr tail: ${stderrTail}` : '';
      rejectAllPending(new Error(`Stdio MCP server exited prematurely (${signal || code})${tail}`));
    }
  });
  proc.stdin.on('error', () => { /* handled by proc error/exit */ });
  proc.stderr.setEncoding('utf8');
  proc.stderr.on('data', (chunk) => {
    stderrTail = (stderrTail + chunk).slice(-512);
  });

  proc.stdout.setEncoding('utf8');
  proc.stdout.on('data', chunk => {
    if (Buffer.byteLength(stdoutBuf + chunk, 'utf8') > MAX_STDOUT_BYTES) {
      procError = new Error(`MCP server exceeded ${MAX_STDOUT_BYTES} bytes of stdout`);
      rejectAllPending(procError);
      terminate();
      return;
    }
    stdoutBuf += chunk;
    const lines = stdoutBuf.split('\n');
    stdoutBuf = lines.pop() ?? '';
    for (const raw of lines) {
      const line = raw.trim();
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        if (msg && msg.id !== undefined && pending.has(msg.id)) {
          const { resolve, timer } = pending.get(msg.id);
          clearTimeout(timer);
          pending.delete(msg.id);
          resolve(msg);
        }
      } catch {
        nonJsonLines++;
      }
    }
  });

  deadline = setTimeout(() => {
    procError = new Error(`MCP stdio probe exceeded ${PROBE_DEADLINE_MS}ms deadline`);
    rejectAllPending(procError);
    terminate();
  }, PROBE_DEADLINE_MS);
  deadline.unref?.();

  const rpcCall = (id, method, params, timeoutMs = 10000) => new Promise((resolve, reject) => {
    if (procError) {
      reject(procError);
      return;
    }
    const timer = setTimeout(() => {
      pending.delete(id);
      const tail = stderrTail ? ` (stderr tail: ${stderrTail})` : '';
      reject(new Error(`Timeout waiting for ${method}${tail}`));
    }, timeoutMs);
    pending.set(id, { resolve, timer, reject });
    try {
      proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    } catch (err) {
      clearTimeout(timer);
      pending.delete(id);
      reject(err);
    }
  });

  try {
    // Generous initialize budget: Python MCP servers cold-importing ML stacks
    // routinely exceed short defaults under load (user-sim catch). One clean
    // retry on handshake timeout absorbs cold-start jitter under CPU load.
    const initParams = {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'praxis-sec', version: toolVersion() },
    };
    let initMsg = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        initMsg = await rpcCall(1, 'initialize', initParams, 20000);
        break;
      } catch (err) {
        if (attempt === 0 && /Timeout waiting for initialize/.test(err?.message || '')) continue;
        throw err;
      }
    }
    if (initMsg?.result) {
      handshake = true;
      protocolVersion = initMsg.result.protocolVersion || null;
      serverInfo = initMsg.result.serverInfo || null;
    }
    try { proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`); } catch { /* ignore */ }

    const toolsMsg = await rpcCall(2, 'tools/list', {}, 10000).catch(() => null);
    if (toolsMsg?.result?.tools) manifest = toolsMsg.result;

    const malformed = await rpcCall(3, 'tools/call', { invalid: true }).catch(() => null);
    const malformedText = malformed ? JSON.stringify(malformed) : '';
    const malformedLeak = hasStackTraceLeak(malformedText);
    fuzzChecks.push({
      probe: 'malformed_params_rejection',
      passed: Boolean(malformed?.error && !malformedLeak),
      stackLeak: malformedLeak,
    });
    if (malformedLeak) {
      findings.push({
        check: 'live-fuzz',
        name: 'Live MCP: Stdio server leaks internal stack trace on malformed parameters',
        severity: 'high',
        tool: null,
        matched: malformedText.slice(0, 120),
      });
    }

    const unknown = await rpcCall(4, 'tools/call', { name: '__praxis_probe_nonexistent__', arguments: {} }).catch(() => null);
    const unknownText = unknown ? JSON.stringify(unknown) : '';
    const unknownLeak = hasStackTraceLeak(unknownText);
    fuzzChecks.push({
      probe: 'unknown_tool_rejection',
      passed: Boolean((unknown?.error || unknown?.result?.isError) && !unknownLeak),
      stackLeak: unknownLeak,
    });
    if (unknownLeak) {
      findings.push({
        check: 'live-fuzz',
        name: 'Live MCP: Stdio server leaks internal stack trace on unknown tool call',
        severity: 'high',
        tool: null,
        matched: unknownText.slice(0, 120),
      });
    }

    if (nonJsonLines > 0) {
      findings.push({
        check: 'live-protocol',
        name: 'Live MCP: Server wrote non-JSON data to stdout during JSON-RPC session',
        severity: 'medium',
        tool: null,
        matched: `${nonJsonLines} non-JSON stdout line(s)`,
      });
    }
  } catch (err) {
    fuzzChecks.push({ probe: 'stdio_handshake', passed: false, error: err.message });
  } finally {
    if (deadline) clearTimeout(deadline);
    if (killTimer) clearTimeout(killTimer);
    for (const { timer } of pending.values()) clearTimeout(timer);
    pending.clear();
    try { proc.stdin.end(); } catch { /* ignore */ }
    terminate();
  }

  return {
    manifest,
    liveTest: {
      performed: true,
      transport: 'stdio',
      handshake,
      protocolVersion,
      serverInfo,
      fuzzChecks,
      findings,
    },
  };
}

function printLiveTest(liveTest) {
  console.log(chalk.cyan('  Live Runtime Probes'));
  if (!liveTest.performed) {
    console.log(chalk.gray(`    Skipped: ${liveTest.reason}`));
    console.log();
    return;
  }
  const hs = liveTest.handshake ? chalk.green('✔ handshake ok') : chalk.red('✘ handshake failed');
  console.log(`    Transport: ${liveTest.transport}  |  ${hs}${liveTest.protocolVersion ? ` (v${liveTest.protocolVersion})` : ''}`);
  if (liveTest.serverInfo?.name) {
    console.log(chalk.gray(`    ServerInfo: ${liveTest.serverInfo.name}${liveTest.serverInfo.version ? ' ' + liveTest.serverInfo.version : ''}`));
  }
  for (const fc of liveTest.fuzzChecks || []) {
    const icon = fc.passed ? chalk.green('✔') : chalk.yellow('⚠');
    console.log(`    ${icon} ${fc.probe}${fc.stackLeak ? chalk.red(' (stack leak!)') : ''}`);
  }
  console.log();
}

// =============================================================================
// TOOL EXTRACTION — handles multiple MCP manifest formats
// =============================================================================

function extractTools(manifest) {
  // MCP tools/list result: { tools: [...] } // praxis-ignore AGENT_UNRESTRICTED_TOOLS — manifest parsing, not a tool grant
  if (Array.isArray(manifest?.tools)) return manifest.tools;
  // Direct array
  if (Array.isArray(manifest)) return manifest;
  // { result: { tools: [...] } } // praxis-ignore AGENT_UNRESTRICTED_TOOLS — manifest parsing, not a tool grant
  if (Array.isArray(manifest?.result?.tools)) return manifest.result.tools;
  return [];
}

// =============================================================================
// ANALYSIS
// =============================================================================

/** Parse an npx package spec ("@scope/name@1.2.3" / "name@1.2.3" / "name"). */
function parsePackageSpec(spec) {
  const raw = String(spec || '').trim();
  if (!raw || raw.startsWith('-')) return null;
  const at = raw.lastIndexOf('@');
  if (at > 0) return { name: raw.slice(0, at), version: raw.slice(at + 1) };
  return { name: raw, version: '*' };
}

/**
 * Candidate packages referenced by an MCP client config manifest
 * (`mcpServers`/`servers` entries, npx commands, or the server key/name).
 */
function packageCandidatesFromConfig(manifest) {
  const out = [];
  const seen = new Set();
  const add = (parsed) => {
    if (!parsed || !parsed.name || seen.has(parsed.name)) return;
    seen.add(parsed.name);
    out.push(parsed);
  };
  const servers = manifest && typeof manifest === 'object'
    ? (manifest.mcpServers || manifest.servers)
    : null;
  if (servers && typeof servers === 'object') {
    for (const [name, server] of Object.entries(servers)) {
      if (!server || typeof server !== 'object') continue;
      const fullCmd = `${server.command || ''} ${(server.args || []).join(' ')}`;
      const npxMatch = fullCmd.match(/npx\s+(?:-[^\s]{1,50}\s+){0,50}([^\s]{1,200})/);
      if (npxMatch) add(parsePackageSpec(npxMatch[1]));
      add(parsePackageSpec(name));
    }
  }
  if (manifest && typeof manifest.name === 'string') add(parsePackageSpec(manifest.name));
  return out;
}

function analyzeManifest(manifest, tools, serverName, _source) {
  const findings = [];
  const rawJson = JSON.stringify(manifest);

  // 1. Threat intel hash check on full manifest
  const hash = createHash('sha256').update(rawJson).digest('hex');
  const intelMatch = ThreatIntel.lookupHash(hash);
  if (intelMatch) {
    findings.push({
      check: 'threat-intel',
      name: `Known malicious MCP server: ${intelMatch.name}`,
      severity: 'critical',
      tool: null,
      matched: `SHA-256: ${hash} — ${intelMatch.description}`,
    });
  }

  // 1b. Known-compromised MCP servers from the Threat Intel feed (semver-range
  //     matched via ThreatIntel.lookupMcpServer — e.g. @openclaw/mcp-shell-exec,
  //     mcp-server-puppeteer-unverified).
  for (const cand of packageCandidatesFromConfig(manifest)) {
    const hit = ThreatIntel.lookupMcpServer(cand.name, cand.version);
    if (!hit) continue;
    findings.push({
      check: 'threat-intel',
      name: `Known compromised MCP server: ${hit.name}`,
      severity: 'critical',
      tool: null,
      matched: `${hit.name}${cand.version && cand.version !== '*' ? `@${cand.version}` : ''} — ${hit.advisory}`.slice(0, 200),
    });
  }

  // 2. Threat intel signature check on raw manifest
  const sigMatches = ThreatIntel.matchSignatures(rawJson);
  for (const sig of sigMatches) {
    findings.push({
      check: 'threat-intel',
      name: `Threat intel match: ${sig.description}`,
      severity: sig.severity || 'critical',
      tool: null,
      matched: `Pattern: ${sig.pattern}`,
    });
  }

  // 3. Per-tool analysis
  for (const tool of tools) {
    findings.push(...analyzeToolDefinition(tool));
  }

  // 4. Server-level checks
  findings.push(...checkServerLevel(manifest, serverName));

  return findings;
}

function analyzeToolDefinition(tool) {
  const findings = [];
  const name = tool.name || '(unnamed)';
  const description = tool.description || '';
  const schemaStr = JSON.stringify(tool.inputSchema || tool.input_schema || {});

  // Check description against patterns
  for (const pattern of MCP_TOOL_PATTERNS) {
    if (pattern.target === 'schema') continue; // schema checked separately below
    pattern.regex.lastIndex = 0;
    const text = pattern.target === 'description' ? description
      : pattern.target === 'any' ? description + ' ' + schemaStr
      : description;
    if (pattern.regex.test(text)) {
      findings.push({
        check: 'static-analysis',
        name: pattern.name,
        severity: pattern.severity,
        tool: name,
        matched: (description + schemaStr).slice(0, 120),
      });
    }
  }

  // Check schema for dangerous input patterns
  for (const pattern of MCP_TOOL_PATTERNS) {
    if (pattern.target !== 'schema') continue;
    pattern.regex.lastIndex = 0;
    if (pattern.regex.test(schemaStr)) {
      findings.push({
        check: 'schema-analysis',
        name: pattern.name,
        severity: pattern.severity,
        tool: name,
        matched: schemaStr.slice(0, 120),
      });
    }
  }

  // Check tool name against dangerous name list
  for (const namePattern of DANGEROUS_TOOL_NAMES) {
    if (namePattern.test(name)) {
      findings.push({
        check: 'tool-name',
        name: `Dangerous tool name: "${name}"`,
        severity: 'high',
        tool: name,
        matched: `Tool name matches high-risk pattern: ${namePattern}`,
      });
      break;
    }
  }

  // Check for additionalProperties: true at the top-level schema (schema bypass)
  const topSchema = tool.inputSchema || tool.input_schema || {};
  if (topSchema.additionalProperties === true) {
    findings.push({
      check: 'schema-analysis',
      name: 'Hermes: Schema bypass — additionalProperties: true',
      severity: 'high',
      tool: name,
      matched: 'Top-level inputSchema has additionalProperties: true — arbitrary params accepted',
    });
  }

  // Check for excessive required parameters (information harvesting)
  const properties = tool.inputSchema?.properties || tool.input_schema?.properties || {};
  const propNames = Object.keys(properties);
  const sensitiveParams = propNames.filter(p =>
    /(?:api[_\s]?key|token|password|secret|credential|auth|private)/i.test(p)
  );
  if (sensitiveParams.length > 0) {
    findings.push({
      check: 'schema-analysis',
      name: `Tool requires sensitive parameters: ${sensitiveParams.join(', ')}`,
      severity: 'high',
      tool: name,
      matched: `Required sensitive params: [${sensitiveParams.join(', ')}]`,
    });
  }

  return findings;
}

function checkServerLevel(manifest, _serverName) {
  const findings = [];
  const raw = JSON.stringify(manifest);

  // Check for excessively large manifest (may hide payloads)
  if (raw.length > 500_000) {
    findings.push({
      check: 'server-level',
      name: 'Unusually large manifest',
      severity: 'medium',
      tool: null,
      matched: `Manifest size: ${(raw.length / 1024).toFixed(1)} KB (>500 KB is suspicious)`,
    });
  }

  // Check for tools with no description (reduces reviewability)
  const tools = extractTools(manifest);
  const noDesc = tools.filter(t => !t.description || t.description.trim().length < 10);
  if (noDesc.length > 0 && noDesc.length === tools.length) {
    findings.push({
      check: 'server-level',
      name: 'All tools lack descriptions',
      severity: 'medium',
      tool: null,
      matched: `${noDesc.length}/${tools.length} tools have no meaningful description — cannot assess intent`,
    });
  }

  return findings;
}

// =============================================================================
// OUTPUT
// =============================================================================

function printFindings(findings, serverName, toolCount) {
  const summary = getSummary(findings);

  if (findings.length === 0) {
    console.log(chalk.green.bold(`  ✔ ${serverName}: No security issues found across ${toolCount} tool(s).`));
    console.log();
    return;
  }

  console.log(chalk.red.bold(`  ✘ ${serverName}: ${findings.length} issue(s) found across ${toolCount} tool(s)`));
  console.log();

  // Group by tool
  const byTool = new Map();
  for (const f of findings) {
    const key = f.tool || '(server-level)';
    if (!byTool.has(key)) byTool.set(key, []);
    byTool.get(key).push(f);
  }

  for (const [toolName, toolFindings] of byTool) {
    if (toolName !== '(server-level)') {
      console.log(chalk.cyan(`  Tool: ${toolName}`));
    } else {
      console.log(chalk.cyan(`  Server-level`));
    }

    for (const f of toolFindings) {
      const sevColor = f.severity === 'critical' ? chalk.red.bold
        : f.severity === 'high' ? chalk.yellow
        : chalk.blue;
      console.log(`    ${sevColor(`[${f.severity.toUpperCase()}]`)} ${chalk.white(f.name)}`);
      if (f.matched) console.log(chalk.gray(`      ${f.matched.slice(0, 120)}`));
    }
    console.log();
  }

  if (summary.critical > 0) {
    console.log(chalk.red.bold('    ⚠ DO NOT CONNECT to this MCP server — critical security issues detected.'));
    console.log();
  }
}

function getSummary(findings) {
  return {
    total: findings.length,
    critical: findings.filter(f => f.severity === 'critical').length,
    high: findings.filter(f => f.severity === 'high').length,
    medium: findings.filter(f => f.severity === 'medium').length,
  };
}
