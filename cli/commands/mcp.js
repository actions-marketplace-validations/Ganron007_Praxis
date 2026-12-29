/**
 * MCP Server
 * ==========
 *
 * Exposes praxis as a Model Context Protocol (MCP) server.
 * Allows AI editors (Claude Desktop, Cursor, Windsurf, Zed) to call
 * praxis's security tools directly during conversations.
 *
 * USAGE:
 *   npx praxis-sec agents serve   Start the MCP server (stdio transport)
 *
 * SETUP (Claude Desktop):
 *   Add to ~/Library/Application Support/Claude/claude_desktop_config.json:
 *   {
 *     "mcpServers": {
 *       "praxis": {
 *         "command": "npx",
 *         "args": ["praxis", "agents", "serve"]
 *       }
 *     }
 *   }
 *
 * AVAILABLE TOOLS:
 *   scan_secrets    - Scan a directory for leaked secrets
 *   get_checklist   - Return the launch-day security checklist
 *   analyze_file    - Analyze a single file for security issues
 *   scan_repo       - Run a full multi-agent security scan on a repo
 *   get_findings    - Read findings from a saved praxis report file
 *   suppress_finding - Add a praxis-ignore comment to suppress a finding
 *   explain_and_fix - Analyze a finding's enclosing function & taint context
 *
 * PROTOCOL:
 *   JSON-RPC 2.0 over stdio (MCP spec: https://modelcontextprotocol.io)
 */

import fs from 'fs';
import path from 'path';
import writeFileAtomic from 'write-file-atomic';
import { displayPath } from '../core/paths.js';
import { redactFinding, isSecretFinding, maskLineSecrets } from '../core/output/redact.js';
import { validateDir } from '../core/fs.js';
import { discoverProjectFiles, scanFileSecrets } from '../core/scanner.js';
import { buildOrchestrator } from '../agents/index.js';
import { BaseAgent } from '../agents/base-agent.js';
import { PATTERNS as INJECTION_PATTERNS } from '../agents/injection-tester.js';
import { PATTERNS as AUTH_PATTERNS } from '../agents/auth-bypass-agent.js';
import { PATTERNS as MCP_PATTERNS } from '../agents/mcp-security-agent.js';
import { PATTERNS as AGENTIC_PATTERNS } from '../agents/agentic-security-agent.js';
import { HERMES_FILE_PATTERNS } from '../agents/hermes-security-agent.js';
import { PATTERNS as SSRF_PATTERNS } from '../agents/ssrf-prober.js';
import { STATIC_PATTERNS as LLM_PATTERNS } from '../agents/llm-redteam.js';
import { PATTERNS as RAG_PATTERNS } from '../agents/rag-security-agent.js';
import { CLIENT_PATTERNS as SUPABASE_PATTERNS } from '../agents/supabase-rls-agent.js';
import { PATTERNS as VIBE_PATTERNS } from '../agents/vibe-coding-agent.js';
import { toolVersion } from '../core/version.js';
import { ScoringEngine } from '../agents/scoring-engine.js';
import { autoDetectProvider } from '../providers/llm-provider.js';
import { DeepAnalyzer } from '../agents/deep-analyzer.js';
import { ASTParser, ScopeTree, TaintTracker } from '../core/ast/index.js';
import { AUTOFIX_RULES, findAutofixRule } from '../utils/autofix-rules.js';
import { LAUNCH_DAY_CHECKLIST, MCP_CHECKLIST_IDS } from '../utils/checklist-data.js';

// =============================================================================
// MCP TOOL DEFINITIONS
// =============================================================================

const TOOLS = [
  {
    name: 'scan_secrets',
    description: 'Scan a directory or file for leaked secrets, API keys, and credentials. Returns structured findings with severity, file location, and remediation advice.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'The directory or file path to scan. Use "." for the current directory.',
        },
        includeTests: {
          type: 'boolean',
          description: 'Whether to include test files in the scan (default: false)',
        },
      },
      required: ['path'],
    },
  },
  {
    name: 'get_checklist',
    description: 'Return the praxis launch-day security checklist as structured data. Use this to guide users through pre-launch security checks.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'analyze_file',
    description: 'Analyze a single file for security issues including secrets, hardcoded credentials, and dangerous patterns.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'The absolute or relative path to the file to analyze.',
        },
      },
      required: ['path'],
    },
  },
  {
    name: 'scan_repo',
    description: 'Run a full multi-agent security scan on a repository or directory. Runs the 28 built-in Praxis security agents (injection, auth bypass, secrets, supply chain, LLM security, etc.) and returns a structured findings report with severity ratings and remediation advice. Use this when the user asks to audit, scan, or check the security of their project.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'The directory path to scan. Use "." for current directory.',
        },
        agents: {
          type: 'array',
          items: { type: 'string' },
          description: 'Specific agent names to run (optional). Omit to run all agents.', // praxis-ignore AGENT_RECURSIVE_INVOCATION — JSON Schema property help text, not an agent definition
        },
        llm: {
          type: 'boolean',
          description: 'Enable LLM-powered deep analysis for critical/high findings (default: false). Requires ANTHROPIC_API_KEY or similar env var.',
        },
        outputFile: {
          type: 'string',
          description: 'Optional path to save the JSON report for later retrieval with get_findings.',
        },
      },
      required: ['path'],
    },
  },
  {
    name: 'get_findings',
    description: 'Read and return findings from a praxis JSON report file previously saved by scan_repo or the praxis CLI (praxis scan full --json). Useful for reviewing or referencing a prior scan without re-running it.',
    inputSchema: {
      type: 'object',
      properties: {
        reportPath: {
          type: 'string',
          description: 'Path to the praxis JSON report file (e.g. praxis-report.json).',
        },
        severity: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'low'],
          description: 'Filter findings by minimum severity (optional).',
        },
      },
      required: ['reportPath'],
    },
  },
  {
    name: 'suppress_finding',
    description: 'Add a praxis-ignore comment to a specific line in a file to suppress a false-positive security finding. The comment tells praxis\'s scanner to skip that line in future scans. Always explain why the suppression is safe.',
    inputSchema: {
      type: 'object',
      properties: {
        file: {
          type: 'string',
          description: 'Path to the file containing the false-positive finding.',
        },
        line: {
          type: 'number',
          description: 'Line number of the finding to suppress (1-indexed).',
        },
        reason: {
          type: 'string',
          description: 'Brief explanation of why this finding is a false positive (appended to the ignore comment).',
        },
      },
      required: ['file', 'line', 'reason'],
    },
  },
  {
    name: 'explain_and_fix',
    description: 'Provide an instant AST-aware explanation and unified diff fix preview for a specific security finding in a file for IDEs and editor extensions.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Path to the file containing the finding' },
        line: { type: 'number', description: 'Line number of the finding' },
        rule: { type: 'string', description: 'Rule name or ID' },
        category: { type: 'string', description: 'Finding category (optional, e.g. secrets); helps snippet redaction context' },
      },
      required: ['file', 'line', 'rule'],
    },
  },
];

// =============================================================================
// TOOL IMPLEMENTATIONS
// =============================================================================

async function scanSecrets({ path: targetPath, includeTests = false }) {
  const absolutePath = path.resolve(targetPath);

  if (!fs.existsSync(absolutePath)) {
    return { error: `Path does not exist: ${absolutePath}` };
  }

  const stat = fs.statSync(absolutePath);
  const files = stat.isFile()
    ? [absolutePath]
    : await findFiles(absolutePath, includeTests);

  const results = [];

  for (const file of files) {
    const findings = scanFile(file);
    if (findings.length > 0) {
      results.push({ file: path.relative(process.cwd(), file), findings });
    }
  }

  return {
    filesScanned: files.length,
    totalFindings: results.reduce((sum, r) => sum + r.findings.length, 0),
    clean: results.length === 0,
    findings: results,
    summary: results.length === 0
      ? 'No secrets detected.'
      : `Found ${results.reduce((s, r) => s + r.findings.length, 0)} secret(s) across ${results.length} file(s).`,
    fix: results.length > 0
      ? 'Move secrets to environment variables. Add .env to .gitignore. Rotate any already-committed credentials.'
      : null,
  };
}

function getChecklist() {
  // Canonical source: cli/utils/checklist-data.js (DES-09). MCP emits its
  // historical 14-item shape/order from the shared records.
  const byId = new Map(LAUNCH_DAY_CHECKLIST.map(i => [i.id, i]));
  return {
    title: 'Praxis Launch-Day Security Checklist',
    items: MCP_CHECKLIST_IDS.map((id, idx) => {
      const item = byId.get(id);
      return { id: idx + 1, category: item.category, check: item.mcpCheck || item.check, command: item.command };
    }),
  };
}

async function analyzeFile({ path: filePath }) {
  const absolutePath = path.resolve(filePath);

  if (!fs.existsSync(absolutePath)) {
    return { error: `File does not exist: ${absolutePath}` };
  }

  const findings = scanFile(absolutePath);

  return {
    file: filePath,
    totalFindings: findings.length,
    clean: findings.length === 0,
    findings,
    summary: findings.length === 0
      ? `No secrets detected in ${path.basename(filePath)}.`
      : `Found ${findings.length} potential secret(s) in ${path.basename(filePath)}.`,
  };
}

export async function mcpScanRepo({ path: targetPath, agents: agentFilter, llm = false, outputFile }, orchestrator = buildOrchestrator()) {
  const rootPath = validateDir(targetPath, { exitOnMissing: false });
  if (!rootPath) {
    return { error: 'Repository scans require an existing directory', scanComplete: false };
  }

  // MCP communicates over stdout as JSON-RPC. Suppress all console output during
  // the scan so spinner text and log lines don't pollute the transport stream.
  const noop = () => {};
  const savedLog   = console.log;
  const savedWarn  = console.warn;
  const savedError = console.error;
  const savedInfo  = console.info;
  console.log = console.warn = console.error = console.info = noop;

  try {
    // Run all agents (quiet:true suppresses ora spinners; console is already nulled)
    const { findings, recon, agentResults } = await orchestrator.runAll(rootPath, {
      agents: agentFilter,
      timeout: 30000,
      concurrency: 6,
      quiet: true,
    });
    const scanErrors = (agentResults ?? []).filter(result => result.success === false)
      .map(result => ({ stage: 'agent', agent: result.agent, message: result.error || 'Agent failed' }));

    // Optional: LLM deep analysis
    let deepStats = null;
    if (llm) {
      const provider = autoDetectProvider(rootPath, {});
      if (provider) {
        const analyzer = new DeepAnalyzer({ provider, budgetCents: 50, verbose: false });
        await analyzer.analyze(findings, { rootPath, recon });
        deepStats = analyzer.getStats();
      } else {
        scanErrors.push({ stage: 'deep-analysis', message: 'Requested LLM analysis has no configured provider' });
      }
    }

    // Score
    const scorer = new ScoringEngine();
    const scoreResult = scorer.compute(findings);
    const score = scoreResult.score;
    const grade = scoreResult.grade.letter;

    const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
    const bySeverity = {};
    for (const sev of SEV_ORDER) {
      bySeverity[sev] = findings.filter(f => f.severity === sev).length;
    }

    const report = {
      scannedAt: new Date().toISOString(),
      rootPath,
      scanComplete: scanErrors.length === 0,
      scanErrors,
      dependencyAudit: 'skipped',
      score,
      grade,
      totalFindings: findings.length,
      bySeverity,
      findings: findings.map(f => ({
        title:         f.title,
        severity:      f.severity,
        category:      f.category,
        rule:          f.rule,
        file:          f.file ? displayPath(f.file, rootPath) : null,
        line:          f.line,
        description:   f.description,
        fix:          f.fix,
        confidence:    f.confidence,
        ...(f.deepAnalysis ? { deepAnalysis: f.deepAnalysis } : {}),
      })),
      ...(deepStats ? { deepAnalysis: deepStats } : {}),
      summary: `${scanErrors.length ? 'Incomplete scan. ' : ''}Score: ${score}/100 (${grade}) — ${findings.length} finding(s): ${bySeverity.critical} critical, ${bySeverity.high} high, ${bySeverity.medium} medium, ${bySeverity.low} low.`,
    };

    if (outputFile) {
      const outPath = path.resolve(outputFile);
      fs.writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf-8');
      report.savedTo = outPath;
    }

    return report;
  } catch (err) {
    return { error: `Scan failed: ${err.message}`, scanComplete: false, scanErrors: [{ stage: 'scan', message: err.message }] };
  } finally {
    // Always restore console so other tool calls are not affected
    console.log   = savedLog;
    console.warn  = savedWarn;
    console.error = savedError;
    console.info  = savedInfo;
  }
}

export function mcpGetFindings({ reportPath, severity }) {
  const absPath = path.resolve(reportPath);

  if (!fs.existsSync(absPath)) {
    return { error: `Report file not found: ${absPath}` };
  }

  let report;
  try {
    report = JSON.parse(fs.readFileSync(absPath, 'utf-8'));
  } catch (err) {
    return { error: `Failed to parse report: ${err.message}` };
  }

  const findings = report.findings ?? [];
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
  const filtered = severity
    ? findings.filter(f => (SEV_RANK[f.severity] ?? 0) >= (SEV_RANK[severity] ?? 0))
    : findings;

  return {
    reportPath:    absPath,
    scannedAt:     report.scannedAt,
    score:         report.score,
    grade:         report.grade,
    scanComplete:  report.scanComplete,
    scanErrors:    report.scanErrors,
    dependencyAudit: report.dependencyAudit,
    totalFindings: filtered.length,
    bySeverity:    report.bySeverity,
    findings:      filtered,
    summary:       report.summary,
    ...(severity ? { filter: `severity >= ${severity}` } : {}),
  };
}

const CRITICAL_AGENT_PATTERNS = [
  ...INJECTION_PATTERNS,
  ...AUTH_PATTERNS,
  ...MCP_PATTERNS,
  ...AGENTIC_PATTERNS,
  ...HERMES_FILE_PATTERNS,
  ...SSRF_PATTERNS,
  ...LLM_PATTERNS,
  ...RAG_PATTERNS,
  ...SUPABASE_PATTERNS,
  ...VIBE_PATTERNS,
].filter(p => p && p.severity === 'critical' && p.regex);
const criticalPatternChecker = new BaseAgent('SuppressCheck', 'Sync critical pattern checker', 'injection');

export function mcpSuppressFinding({ file, line, reason }) {
  const absPath = path.resolve(file);

  if (!fs.existsSync(absPath)) {
    return { error: `File not found: ${absPath}` };
  }

  let content;
  try {
    content = fs.readFileSync(absPath, 'utf-8');
  } catch (err) {
    return { error: `Cannot read file: ${err.message}` };
  }

  const lines = content.split('\n');
  const lineIdx = line - 1; // Convert to 0-indexed

  if (!Number.isInteger(line) || lineIdx < 0 || lineIdx >= lines.length) {
    return { error: `Line ${line} is out of range (file has ${lines.length} lines)` };
  }

  const targetLine = lines[lineIdx];

  // Already suppressed?
  if (/praxis-ignore/i.test(targetLine)) {
    return { alreadySuppressed: true, file: absPath, line, message: 'Line already has a praxis-ignore comment.' };
  }

  // Critical check across both secret patterns and critical agent pattern rules:
  const fileFindings = [...scanFile(absPath)];
  try {
    fileFindings.push(...criticalPatternChecker.scanFileWithPatterns(absPath, CRITICAL_AGENT_PATTERNS));
  } catch { /* best effort on agent check; secret check still applies */ }

  const criticalFinding = fileFindings.find(f => f.line === line && f.severity === 'critical');
  if (criticalFinding) {
    return { error: `Cannot suppress critical severity finding: ${criticalFinding.description || criticalFinding.title || criticalFinding.rule}` };
  }

  const isSlashComment = /\.(js|ts|jsx|tsx|mjs|cjs|java|c|cpp|cs|go|rs|swift|kt)$/i.test(file);
  const isHashComment = /\.(py|rb|sh|bash|yaml|yml|toml)$/i.test(file);
  if (!isSlashComment && !isHashComment) {
    return { error: 'Suppression requires a supported source-code comment syntax' };
  }
  const safeReason = String(reason ?? '').replace(/[\r\n\u2028\u2029]/g, ' ').trim();
  if (!safeReason) return { error: 'A suppression reason is required' };
  const ignoreComment = `${isHashComment ? '#' : '//'} praxis-ignore — ${safeReason}`;
  const cr = targetLine.endsWith('\r') ? '\r' : '';
  lines[lineIdx] = `${targetLine.replace(/\r$/, '')} ${ignoreComment}${cr}`;
  try {
    writeFileAtomic.sync(absPath, lines.join('\n'), { encoding: 'utf8' });
  } catch (err) {
    return { error: `Cannot write file: ${err.message}` };
  }

  // Log only successful suppression writes for manual audit.
  const suppressionsDir = path.join(process.cwd(), '.praxis');
  if (!fs.existsSync(suppressionsDir)) {
    try {
      fs.mkdirSync(suppressionsDir, { recursive: true });
    } catch {}
  }
  const suppressionsFile = path.join(suppressionsDir, 'suppressions.json');
  let suppressions = [];
  if (fs.existsSync(suppressionsFile)) {
    try {
      suppressions = JSON.parse(fs.readFileSync(suppressionsFile, 'utf-8'));
    } catch {}
  }
  suppressions.push({
    file: path.relative(process.cwd(), absPath),
    line,
    reason: safeReason,
    timestamp: new Date().toISOString(),
    status: 'pending_review'
  });
  try {
    fs.writeFileSync(suppressionsFile, JSON.stringify(suppressions, null, 2), 'utf-8');
  } catch {}

  return {
    suppressed:    true,
    file:          absPath,
    originalLine:  line,
    insertedLine:  line,
    comment:       ignoreComment,
    message:       `Added trailing praxis-ignore comment on line ${line} in ${path.basename(file)}.`,
  };
}

// =============================================================================
// SCAN UTILITIES (shared with scan command)
// =============================================================================

async function findFiles(rootPath, includeTests) {
  return discoverProjectFiles(rootPath, { includeTests });
}

function scanFile(filePath) {
  return scanFileSecrets(filePath, { dedupBy: 'none' });
}

function buildFixPreview(filePath, lines, line, rule) {
  const idx = line - 1;
  const rawLine = lines[idx] ?? '';
  const origLine = rawLine.replace(/\r$/, '');
  const before = lines.slice(Math.max(0, idx - 2), idx).map(l => l.replace(/\r$/, ''));
  const after = lines.slice(idx + 1, Math.min(lines.length, idx + 3)).map(l => l.replace(/\r$/, ''));

  let matchedRule = rule ? findAutofixRule(rule) : null;
  if (!matchedRule) {
    matchedRule = AUTOFIX_RULES.find(r => {
      const re = new RegExp(r.match.source, r.match.flags.replace('g', ''));
      return re.test(origLine);
    }) || null;
  }

  let fixedLine = origLine;
  let rationale = null;
  if (matchedRule) {
    fixedLine = matchedRule.replace(origLine);
    rationale = matchedRule.description;
  } else if (/http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0))/i.test(origLine)) {
    fixedLine = origLine.replace(/http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0))/gi, 'https://');
    rationale = 'Enforce TLS (HTTPS) for non-local remote endpoint URLs';
  }

  const startLine = Math.max(1, line - before.length);
  const codeWindow = [
    ...before.map((text, offset) => ({ line: startLine + offset, text })),
    { line, text: origLine, target: true },
    ...after.map((text, offset) => ({ line: line + 1 + offset, text })),
  ];

  if (fixedLine !== origLine) {
    const rel = displayPath(path.resolve(filePath), process.cwd());
    const hunkCount = before.length + 1 + after.length;
    const diffLines = [
      `--- a/${rel}`,
      `+++ b/${rel}`,
      `@@ -${startLine},${hunkCount} +${startLine},${hunkCount} @@`,
      ...before.map(l => ` ${l}`),
      `-${origLine}`,
      `+${fixedLine}`,
      ...after.map(l => ` ${l}`),
    ];
    return {
      fixAvailable: true,
      unifiedDiff: diffLines.join('\n'),
      suggestedFix: rationale,
      codeWindow,
    };
  }

  return {
    fixAvailable: false,
    unifiedDiff: null,
    suggestedFix: null,
    codeWindow,
  };
}

export async function explainAndFix({ file: filePath, line, rule, category }) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    return { error: `File does not exist: ${filePath}` };
  }

  try {
    const content = fs.readFileSync(abs, 'utf-8');
    const lines = content.split('\n');
    if (!Number.isInteger(line) || line < 1 || line > lines.length) {
      return { error: `Line ${line} is out of range (file has ${lines.length} lines)` };
    }
    const findingLine = (lines[line - 1] || '').replace(/\r$/, '');

    const parsed = ASTParser.parse(content, filePath);
    const scopeTree = ScopeTree.build(parsed.ast, content);
    const encFn = scopeTree.getEnclosingFunction(line);
    const taint = TaintTracker.evaluateFinding({
      file: filePath,
      line,
      matched: findingLine,
      code: content,
      scopeTree,
      category: category || null,
    });

    const preview = buildFixPreview(filePath, lines, line, rule);
    let suggestedFix = preview.suggestedFix;
    if (!suggestedFix) {
      if (taint.isSanitized) {
        suggestedFix = 'Input already passes through a detected sanitizer; verify sanitizer coverage on all code paths before suppressing.';
      } else if (taint.isStatic) {
        suggestedFix = 'Value resolves to a static literal/constant in scope; confirm no dynamic concatenation reaches this sink.';
      } else {
        suggestedFix = `Remediation required for ${rule || 'this finding'} on line ${line}: validate inputs with an explicit schema or parameterized API and avoid dynamic code/command execution.`;
      }
    }

    // Unconditional snippet scrubbing: code windows/diffs embed raw source
    // lines, which may contain the very secret being explained.
    const safeCodeWindow = (preview.codeWindow || []).map(e => ({ ...e, text: maskLineSecrets(e.text, null) }));
    const safeDiff = preview.unifiedDiff ? maskLineSecrets(preview.unifiedDiff, null) : preview.unifiedDiff;
    return {
      file: filePath,
      line,
      rule,
      category: category || (isSecretFinding({ rule }) ? 'secrets' : null),
      enclosingFunction: encFn ? encFn.name : '(top-level)',
      taintAnalysis: taint,
      fixAvailable: preview.fixAvailable,
      unifiedDiff: safeDiff,
      codeWindow: safeCodeWindow,
      suggestedFix,
      isSanitized: taint.isSanitized,
      isStatic: taint.isStatic,
    };
  } catch (err) {
    return { error: `Could not analyze file: ${err.message}` };
  }
}

// =============================================================================
// MCP STDIO SERVER
// =============================================================================

// Tool results cross into the calling agent's transcript/logs, so they must
// uphold the same secret-redaction invariant as CLI reports: raw matched
// secret values never leave the process. Walks the result; objects carrying
// a `matched` field go through the central redactFinding, and code-bearing
// string fields under a secret-rule context go through maskLineSecrets
// (the same line masker the HTML/terminal renderers use).
function scrubSecretTokens(text) {
  return maskLineSecrets(String(text), null);
}

function redactMcpResult(value, secretCtx = false) {
  if (Array.isArray(value)) return value.map((v) => redactMcpResult(v, secretCtx));
  if (value && typeof value === 'object') {
    const ctx = secretCtx || isSecretFinding(value);
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (ctx && typeof v === 'string' && ['codeWindow', 'unifiedDiff', 'snippet', 'code', 'originalLine', 'text'].includes(k)) {
        out[k] = scrubSecretTokens(v);
      } else {
        out[k] = redactMcpResult(v, ctx);
      }
    }
    if (typeof out.matched === 'string') {
      const redacted = redactFinding(out);
      out.matched = redacted.matched;
      if (Array.isArray(out.codeContext)) out.codeContext = redacted.codeContext;
    }
    return out;
  }
  return value;
}

export async function mcpCommand() {
  // MCP uses JSON-RPC 2.0 over stdio
  process.stdin.setEncoding('utf-8');

  let buffer = '';
  let queue = Promise.resolve();

  const processLine = async (line) => {
    if (!line.trim()) return;
    let request;
    try {
      request = JSON.parse(line);
    } catch (err) {
      const errorResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error', data: err.message },
      };
      process.stdout.write(JSON.stringify(errorResponse) + '\n');
      return;
    }

    if (!request || typeof request !== 'object') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' },
      }) + '\n');
      return;
    }

    try {
      const response = await handleRequest(request);
      if (response !== null && response !== undefined) {
        process.stdout.write(JSON.stringify(response) + '\n');
      }
    } catch (err) {
      if (request.id !== undefined) {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0',
          id: request.id,
          error: { code: -32603, message: 'Internal error', data: err.message },
        }) + '\n');
      }
    }
  };

  process.stdin.on('data', (chunk) => {
    buffer += chunk;

    // MCP messages are newline-delimited JSON
    const lines = buffer.split('\n');
    buffer = lines.pop(); // Keep incomplete line in buffer

    for (const line of lines) {
      queue = queue.then(() => processLine(line));
    }
  });

  process.stdin.on('end', () => {
    if (buffer && buffer.trim()) {
      const trailing = buffer;
      buffer = '';
      queue = queue.then(() => processLine(trailing));
    }
    queue.finally(() => process.exit(0));
  });
}

async function handleRequest(request) {
  const { id, method, params } = request;

  const respond = (result) => ({ jsonrpc: '2.0', id, result });
  const respondError = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

  switch (method) {
    case 'initialize':
      return respond({
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'praxis', version: toolVersion() },
      });

    case 'tools/list':
      return respond({ tools: TOOLS });

    case 'tools/call': {
      const { name, arguments: args = {} } = params && typeof params === 'object' ? params : {};
      if (!name) return respondError(-32602, 'Missing required param: name');

      try {
        let result;
        switch (name) {
          case 'scan_secrets':
            result = await scanSecrets(args);
            break;
          case 'get_checklist':
            result = getChecklist();
            break;
          case 'analyze_file':
            result = await analyzeFile(args);
            break;
          case 'scan_repo':
            result = await mcpScanRepo(args);
            break;
          case 'get_findings':
            result = mcpGetFindings(args);
            break;
          case 'suppress_finding':
            result = await mcpSuppressFinding(args);
            break;
          case 'explain_and_fix':
            result = await explainAndFix(args);
            break;
          default:
            return respondError(-32601, `Unknown tool: ${name}`);
        }

        return respond({
          content: [{ type: 'text', text: JSON.stringify(redactMcpResult(result), null, 2) }],
        });
      } catch (err) {
        return respondError(-32603, err.message);
      }
    }

    case 'notifications/initialized':
      return null; // No response needed for notifications

    default:
      if (id === undefined || id === null) return null; // Notifications must not receive a JSON-RPC response
      return respondError(-32601, `Method not found: ${method}`);
  }
}
