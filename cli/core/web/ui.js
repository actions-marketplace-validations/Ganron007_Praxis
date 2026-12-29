/**
 * Praxis Web UI — slim shell renderer (UI-01)
 * ============================================
 *
 * The frontend itself lives in `public/` as zero-build native ES modules
 * (tokens/layout/components CSS + api/state/router/dom/app + six views),
 * served through the explicit STATIC_ASSETS allowlist in server.js under
 * a strict `script-src 'self'` CSP. This module only renders the static
 * HTML shell and the server-injected bootstrap JSON (agent roster +
 * standards catalog — the same registry the CLI mappers use, so the
 * Standards view cannot drift from scan-time mapping).
 */

import path from 'path';
import { fileURLToPath } from 'url';
import { toolVersion } from '../version.js';
import { ALL_STANDARDS } from '../../utils/standards/index.js';

export const AGENT_ROSTER = [
  { name: 'PromptInjectionProber', category: 'llm', label: 'Prompt Injection & Jailbreaks', desc: 'Static code-surface scanner detecting direct & indirect prompt injection patterns, split-payloads, and jailbreak signatures in source (OWASP LLM01, ATLAS AML.T0051).' },
  { name: 'LLMIntegrationScanner', category: 'llm', label: 'LLM Integration & Code Surface', desc: 'Audits LLM SDK calls, prompt concatenation, system prompt secrets, output handling, and token/timeout bounds (OWASP LLM01/05/07/10).' },
  { name: 'AgenticSecurityAgent', category: 'llm', label: 'Agentic Behavior & Autonomy', desc: 'Audits autonomous tool selection, unbounded recursive execution loops, and missing Human-In-The-Loop (HITL) gates (OWASP LLM06).' },
  { name: 'RAGSecurityAgent', category: 'llm', label: 'RAG & Vector Store Security', desc: 'Detects vector embedding poisoning, untrusted retrieval document injection, and document metadata tampering (OWASP LLM08).' },
  { name: 'ModelFileScanner', category: 'llm', label: 'Model File & Weights Scanner', desc: 'Parses SafeTensors, PyTorch checkpoints, and Pickle files for embedded bytecode execution and malicious model payloads.' },
  { name: 'AgentConfigScanner', category: 'llm', label: 'Agent & Model Configuration', desc: 'Scans system prompt files, temperature/top-p settings, tool permissions, and model endpoint policies for insecure baselines.' },
  { name: 'MemoryPoisoningAgent', category: 'llm', label: 'Agent Memory Poisoning', desc: 'Analyzes vector memory contexts and session retention for persistent injection vulnerabilities.' }, // praxis-ignore AGENT_MEMORY_NO_EXPIRY — UI metadata catalog
  { name: 'MCPSecurityAgent', category: 'mcp', label: 'Model Context Protocol Security', desc: 'Inspects MCP tool manifests, unauthenticated tool execution endpoints, schema injection, and untrusted server bridges.' },
  { name: 'HermesSecurityAgent', category: 'mcp', label: 'Agent Protocol & Subagent Security', desc: 'Audits inter-agent communication protocols, task delegation boundaries, and malicious subagent payload handoffs.' },
  { name: 'ManagedAgentScanner', category: 'mcp', label: 'Managed Orchestrator Security', desc: 'Analyzes LangGraph, CrewAI, AutoGen, and semantic kernel configurations for credential leakage and unconstrained toolsets.' },
  { name: 'AgentAttestationAgent', category: 'governance', label: 'Cryptographic Agent Attestation', desc: 'Validates cryptographic agent identity, execution provenance, signed tool manifests, and tamper-evident run ledgers.' },
  { name: 'AgentTelemetryAgent', category: 'governance', label: 'Observability & Audit Integrity', desc: 'Checks for complete audit logging of agent thought chains, tool invocations, and input/output sanitization traces.' },
  { name: 'AiInfraInventoryAgent', category: 'config', label: 'AI Infrastructure Discovery', desc: 'Inventories self-hosted LLM endpoints, LiteLLM/vLLM gateways, vector DBs, and discovers exposed AI API routes.' },
  { name: 'EndpointAgentAbuseAgent', category: 'vulnerability', label: 'Endpoint Agent Abuse (EAA)', desc: 'Detects malicious tool chaining, arbitrary command execution via agents, and endpoint abuse technique patterns.' },
  { name: 'InjectionTester', category: 'vulnerability', label: 'Code & Injection Vulnerabilities', desc: 'AST and taint-tracking scanner for SQL Injection, OS Command Injection, Path Traversal, and Cross-Site Scripting (XSS).' },
  { name: 'AuthBypassAgent', category: 'auth', label: 'Authentication & Access Control', desc: 'Detects missing authentication guards, flawed JWT validation, privilege escalation, and insecure session management.' },
  { name: 'SSRFProber', category: 'vulnerability', label: 'Server-Side Request Forgery', desc: 'Identifies unvalidated outbound HTTP clients, internal cloud metadata access, and LAN probing sinks.' },
  { name: 'SupplyChainAudit', category: 'supply-chain', label: 'Dependency Supply Chain & KEV', desc: 'Cross-references package manifests against CISA KEV, EPSS exploit predictions, OSV, and GitHub Security Advisories.' },
  { name: 'AgenticSupplyChainAgent', category: 'supply-chain', label: 'Agent Package & Skill Supply Chain', desc: 'Audits community skills, OpenClaw plugins, and agent packages for typosquatting, hidden telemetry, and backdoors.' },
  { name: 'MobileScanner', category: 'mobile', label: 'Mobile App Security', desc: 'Audits React Native / Flutter / Expo apps for insecure storage, deep-link abuse, and cleartext traffic.' },
  { name: 'ConfigAuditor', category: 'config', label: 'Configuration & Infrastructure', desc: 'Scans Dockerfiles, docker-compose, Kubernetes specs, and env templates for exposed ports, root users, and misconfigs.' },
  { name: 'GitHistoryScanner', category: 'secrets', label: 'Git History Secret Detection', desc: 'High-entropy and regex scan through git commits, reflogs, and diffs to discover inadvertently committed API keys and tokens.' },
  { name: 'CICDScanner', category: 'config', label: 'CI/CD Pipeline Security', desc: 'Scans GitHub Actions workflows for untrusted script execution, pull_request_target flaws, and secrets injection.' },
  { name: 'APIFuzzer', category: 'api', label: 'REST & GraphQL API Security (static)', desc: 'Statically analyzes API route definitions for missing rate limiting, BOLA/IDOR object references, and sensitive data overexposure (no dynamic fuzzing).' },
  { name: 'SupabaseRLSAgent', category: 'auth', label: 'Database & RLS Policies', desc: 'Audits Supabase and PostgreSQL schemas for tables with disabled Row Level Security (RLS) or permissive public policies.' },
  { name: 'PIIComplianceAgent', category: 'governance', label: 'PII & Privacy Compliance', desc: 'Detects credit card numbers, SSNs, phone numbers, and personal identifiers logged or transmitted without encryption.' },
  { name: 'VibeCodingAgent', category: 'vulnerability', label: 'AI Hallucination & Vibe Code', desc: 'Detects hallucinated libraries, fake npm/pip packages, insecure copy-paste boilerplate, and AI coding anti-patterns.' },
  { name: 'ExceptionHandlerAgent', category: 'vulnerability', label: 'Exception & Error Handling', desc: 'OWASP A10:2025 scanner detecting empty catch blocks, leaked stack traces, unhandled promise rejections, and fatal panics.' },
];

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const MIME = {
  css: 'text/css; charset=utf-8',
  js: 'text/javascript; charset=utf-8',
  svg: 'image/svg+xml; charset=utf-8',
};

function assetEntry(rel) {
  const file = path.resolve(PUBLIC_DIR, rel);
  if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + path.sep)) {
    throw new Error(`STATIC_ASSETS entry escapes public dir: ${rel}`);
  }
  const mime = MIME[path.extname(file).slice(1)];
  if (!mime) throw new Error(`STATIC_ASSETS entry has no MIME type: ${rel}`);
  return { file, mime };
}

/** Explicit allowlist: URL path → { file, mime }. Anything not listed here 404s (T6). */
export const STATIC_ASSETS = {
  '/assets/praxis-mark.svg': assetEntry('praxis-mark.svg'),
  '/assets/tokens.css': assetEntry('tokens.css'),
  '/assets/layout.css': assetEntry('layout.css'),
  '/assets/components.css': assetEntry('components.css'),
  '/assets/api.js': assetEntry('api.js'),
  '/assets/state.js': assetEntry('state.js'),
  '/assets/dom.js': assetEntry('dom.js'),
  '/assets/router.js': assetEntry('router.js'),
  '/assets/app.js': assetEntry('app.js'),
  '/assets/views/overview.js': assetEntry('views/overview.js'),
  '/assets/views/findings.js': assetEntry('views/findings.js'),
  '/assets/views/standards.js': assetEntry('views/standards.js'),
  '/assets/views/inventory.js': assetEntry('views/inventory.js'),
  '/assets/views/portfolio.js': assetEntry('views/portfolio.js'),
  '/assets/views/scans.js': assetEntry('views/scans.js'),
  '/assets/views/modals.js': assetEntry('views/modals.js'),
};

function standardsCatalog() {
  return ALL_STANDARDS.map(s => ({
    name: s.name,
    version: s.version,
    title: s.title,
    description: s.description || '',
    url: s.url || '',
    controls: (s.controls || []).map(c => ({
      id: c.id,
      title: c.title,
      description: c.description || '',
      detectable: c.detectable !== false,
      reason: c.reason || '',
    })),
  }));
}

const NAV = [
  { route: 'overview', label: 'Overview', group: 'Project' },
  { route: 'findings', label: 'Findings', group: 'Project' },
  { route: 'standards', label: 'Standards', group: 'Project' },
  { route: 'inventory', label: 'Inventory', group: 'Project' },
  { route: 'portfolio', label: 'Portfolio', group: 'Org' },
  { route: 'scans', label: 'Scans', group: 'Project' },
];

/**
 * Returns the static HTML shell. All behaviour lives in the modular
 * ES-module frontend under /assets/; this document carries only the
 * app shell skeleton plus non-sensitive bootstrap JSON.
 */
export function renderFrontend({ authRequired = false } = {}) {
  const bootstrap = {
    version: toolVersion(),
    authRequired: Boolean(authRequired),
    agents: AGENT_ROSTER,
    standards: standardsCatalog(),
  };
  const bootstrapJson = JSON.stringify(bootstrap).replace(/</g, '\\u003c');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Praxis</title>
<link rel="icon" type="image/svg+xml" href="/assets/praxis-mark.svg">
<link rel="stylesheet" href="/assets/tokens.css">
<link rel="stylesheet" href="/assets/layout.css">
<link rel="stylesheet" href="/assets/components.css">
</head>
<body>
<div id="app-shell">
  <div id="sidebar-backdrop" data-action="menu-close"></div>
  <aside id="sidebar">
    <div class="brand">
      <img class="brand-logo" src="/assets/praxis-mark.svg" alt="Praxis" width="34" height="42">
      <div class="brand-text">
        <div class="brand-line">
          <div class="brand-name">Praxis</div>
          <span id="app-version" class="version-pill">v${toolVersion()}</span>
        </div>
      </div>
    </div>
    <nav id="main-nav" aria-label="Primary">
      <div class="nav-group-label">Org</div>
      ${NAV.filter(n => n.group === 'Org').map(n => `<button type="button" class="nav-item" id="nav-${n.route}" data-route="${n.route}" data-action="nav">${n.label}<span class="nav-count" id="nav-count-${n.route}"></span></button>`).join('\n      ')}
      <div class="nav-group-label">Project</div>
      ${NAV.filter(n => n.group === 'Project').map(n => `<button type="button" class="nav-item" id="nav-${n.route}" data-route="${n.route}" data-action="nav">${n.label}<span class="nav-count" id="nav-count-${n.route}"></span></button>`).join('\n      ')}
    </nav>
    <div class="sidebar-foot">
      <div id="llm-status" class="llm-status">LLM: …</div>
      <div id="mode-footer-label" class="mode-footer">Local Server</div>
    </div>
  </aside>
  <div id="main-col">
    <header id="topbar">
      <button type="button" id="btn-menu" class="icon-btn" data-action="menu-open" aria-label="Open navigation">☰</button>
      <img class="topbar-logo" src="/assets/praxis-mark.svg" alt="" width="18" height="24">
      <label class="project-label" for="project-select">Project</label>
      <select id="project-select" class="field topbar-select" aria-label="Active project"></select>
      <select id="scan-select" class="field topbar-select" aria-label="Active scan"></select>
      <span id="partial-pill" class="pill pill-warn" hidden>Partial scan</span>
      <span class="topbar-spacer"></span>
      <button type="button" id="btn-signin" class="btn btn-sm btn-primary" data-action="sign-in" hidden>Sign in</button>
      <span id="mode-badge" class="mode-badge">Loopback · Read-Only</span>
      <button type="button" id="btn-new-scan" class="btn btn-primary" data-action="open-new-scan">New Scan</button>
    </header>
    <main id="view-root" tabindex="-1"></main>
  </div>
</div>
<div id="drawer-backdrop" data-action="drawer-close" hidden></div>
<aside id="detail-drawer" class="drawer" hidden></aside>
<div id="modal-root"></div>
<div id="toast-container" aria-live="polite"></div>
<script type="application/json" id="praxis-bootstrap">${bootstrapJson}</script>
<script type="module" src="/assets/app.js"></script>
</body>
</html>
`;
}
