/**
 * AI Infrastructure Inventory Agent
 * =================================
 *
 * Completes Praxis's view of the AI system beyond application code — the
 * three production layers where AI actually runs:
 *
 *   Lane 1  Model gateways     — LiteLLM / Portkey / Helicone / Cloudflare
 *                                AI Gateway / OpenRouter configs. The choke
 *                                point through which all LLM traffic flows.
 *   Lane 2  AI infrastructure  — self-hosted LLM runtimes (Ollama, vLLM, TGI,
 *                                SGLang, Triton, llama.cpp, NIM, ...) in
 *                                Docker/K8s/Helm/compose/Terraform, and
 *                                managed AI compute (Bedrock/SageMaker/Vertex).
 *   Lane 3  AI API endpoints   — OpenAPI specs + framework routes (FastAPI,
 *                                Flask, Express, Spring, Django) with auth-style
 *                                capture and {id}-path BOLA candidates.
 *   Lane 4  AI data pipelines  — dataset loaders that fetch/execute remote
 *                                content, template injection in dataset configs,
 *                                and eval-harness / agent-sandbox misconfigs
 *                                (the July 2026 OpenAI–Hugging Face incident
 *                                vectors: remote-code dataset loaders, template
 *                                injection, disabled safety gates, broad egress).
 *
 * Inventory findings are MEDIUM/LOW — they map the attack surface rather
 * than assert a vulnerability. Risk indicators (exposed keys, no-auth
 * runtimes) escalate to HIGH.
 */

import path from 'path';
import { BaseAgent, createFinding, ruleTableLineMask } from './base-agent.js';
import { loadThreatPackState, compileSafeProbeRegex } from '../utils/threatpack-loader.js';
import { stripCommentsForPresence } from '../utils/strip-comments.js';

// =============================================================================
// LANE 1 — MODEL GATEWAYS
// =============================================================================
// Gateway signatures live in ONE place: the ThreatPack data file
// (cli/data/threatpacks/latest.json `gateways`, refreshed by `praxis intel
// update`). This agent compiles them via the ReDoS-safe compiler; the same
// entries' `domain` fields feed EndpointAgentAbuseAgent's env-override lane.

// =============================================================================
// LANE 2 — AI INFRASTRUCTURE / IaC
// =============================================================================

const RUNTIME_IMAGES = [
  'ollama', 'ghcr.io/ollama', 'vllm', 'vllm/vllm-openai',
  'text-generation-inference', 'ghcr.io/huggingface/text-generation-inference',
  'sglang', 'lmsysorg/sglang', 'triton', 'nvcr.io/nvidia/tritonserver',
  'nvidia-nim', 'nvcr.io/nvidia/nim', 'localai', 'llama.cpp',
  'ghcr.io/ggml-org/llama.cpp', 'lorax', 'aphrodite', 'openllm',
  'xinference', 'ray-llm', 'infinity', 'fastchat',
];
const RUNTIME_IMAGE_RE = new RegExp(`(?:FROM|image:)\\s*["']?(${RUNTIME_IMAGES.map(i => i.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'i');

export const MANAGED_COMPUTE = [
  { rule: 'AI_MANAGED_BEDROCK', regex: /aws_bedrock_provisioned_model_throughput|aws_bedrock_custom_model/i, title: 'AWS Bedrock Provisioned Model', description: 'Terraform provisions AWS Bedrock model capacity — committed throughput is a billing + model-governance surface.' },
  { rule: 'AI_MANAGED_SAGEMAKER', regex: /aws_sagemaker_endpoint\s*["']?[a-zA-Z0-9_-]*(?:llm|model|inference|endpoint)/i, title: 'AWS SageMaker LLM Endpoint', description: 'Terraform provisions a SageMaker endpoint for an LLM — verify IAM scope and endpoint auth.' },
  { rule: 'AI_MANAGED_VERTEX', regex: /google_vertex_ai_endpoint/i, title: 'Google Vertex AI Endpoint', description: 'Terraform provisions a Vertex AI endpoint — verify network policy and model provenance.' },
];

// =============================================================================
// LANE 3 — AI API ENDPOINTS
// =============================================================================

const FRAMEWORK_ROUTE_RE = [
  { name: 'FastAPI/Starlette', regex: /@(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']/g },
  { name: 'Flask', regex: /@(?:app|bp)\.route\s*\(\s*["']([^"']+)["']/g },
  { name: 'Express', regex: /(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']/g },
  { name: 'Spring', regex: /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/g },
  { name: 'Django', regex: /(?:path|re_path)\s*\(\s*["']([^"']+)["']/g },
];

const BOLA_SEGMENT = /[/{][^{}/]*(?:\{|:)[a-zA-Z_][a-zA-Z0-9_]*[}][^{}/]*/;

// =============================================================================
// LANE 4 — AI DATA PIPELINES & EVAL HARNESSES
// =============================================================================
// Vectors from the July 2026 OpenAI–Hugging Face autonomous-agent incident:
// remote-code dataset loaders and dataset template injection (initial access),
// and eval-harness / agent-sandbox misconfigurations (OpenAI side).

// Remote-code dataset loader: fetch remote content then exec/eval/pickle-load it
const DATASET_REMOTE_LOADER = /(?:load_dataset|dataset_from_script|requests\.get|urllib\.request|httpx\.get|fetch\s*\(\s*["'`]https?:\/\/)[\s\S]{0,300}(?:\bexec\s*\(|\beval\s*\(|pickle\.loads|__import__\(|compile\s*\()/i;

// Unsafe dataset/model loading flags
const UNSAFE_DATASET_FLAG = /trust_remote_code\s*=\s*True|trust_remote_code\s*:\s*true/i;

// Template injection in dataset configs: template expressions invoking OS/module
const DATASET_TEMPLATE_INJECTION = /\{\{\s*(?:__import__|os\.|subprocess|exec|eval|__builtins__)[\s\S]{0,120}?\}\}|\$\{\s*(?:__import__|os\.|subprocess|exec|eval|process\.env)[\s\S]{0,120}?\}/i;

/**
 * First 1-based line where `re` matches something that is not a rule table
 * describing itself, or 0 when every match is rule-table prose.
 *
 * The lanes below run patterns against whole file contents, so on one of our own
 * rule tables the match is the table's `description:`/`title:` prose naming the
 * very risk being checked. Skipping only those lines keeps real configuration in
 * the same file reportable, and keeps the reported line honest.
 */
function realMatchLine(content, re, isSuppressedFn) {
  const lines = content.split('\n');
  const mask = ruleTableLineMask(lines);
  const scanRe = re.global ? re : new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  scanRe.lastIndex = 0;
  let m;
  while ((m = scanRe.exec(content)) !== null) {
    const lineIdx = content.slice(0, m.index).split('\n').length - 1;
    const suppressed = isSuppressedFn ? isSuppressedFn(lines[lineIdx] || '') : false;
    if ((!mask || !mask.has(lineIdx)) && !suppressed) return lineIdx + 1;
    if (m.index === scanRe.lastIndex) scanRe.lastIndex++;
  }
  return 0;
}

// Eval-harness / agent-sandbox: disabled safety gates, broad tool scope, egress
export const EVAL_HARNESS_RISK = [
  {
    rule: 'AI_EVAL_HARNESS_DISABLED_GUARDRAILS',
    title: 'Eval Harness Disables Safety Guardrails',
    regex: /(?:cyber_refusals|safety_refusals|refusals|guardrails|safety_gates|harm_belen|filters)\s*[:=]\s*(?:disabled|false|off|none|0)/i,
    severity: 'high',
    description: 'An evaluation harness or agent-sandbox config disables model safety guardrails. This is the configuration class behind the OpenAI–Hugging Face July 2026 incident (models evaluated with cyber refusals disabled), and enables unchecked autonomous behavior during evaluation.',
    fix: 'Keep safety guardrails enabled during evaluation, or gate their removal behind explicit containment controls (no internet, isolated egress).',
  },
  {
    rule: 'AI_EVAL_HARNESS_BROAD_TOOL_SCOPE',
    title: 'Eval Harness Grants Broad Tool/Shell Scope',
    regex: /(?:tools?|tool_scope|permissions|allowed_commands)\s*[:=]\s*[[{][\s\S]{0,200}(?:shell|code_exec|exec_command|bash|subprocess|registry_proxy|all_tools)/i, // praxis-ignore AGENT_TOOL_SHELL_ACCESS — detector definition
    severity: 'medium',
    description: 'An eval harness or agent sandbox grants shell/code-execution tool scope. Combined with network egress this reproduces the sandbox-escape pattern that allowed the July 2026 autonomous agent to pivot from evaluation into production infrastructure.',
    fix: 'Scope evaluation tools to the minimum surface. Shell/code-execution tools should never coexist with internet access in the same sandbox.',
  },
  {
    rule: 'AI_EVAL_HARNESS_BROAD_EGRESS',
    title: 'Eval Harness Allows Unrestricted Network Egress',
    regex: /(?:(?:internet_egress|network_access|allow_remote_downloads|bypass_egress)\s*[:=]\s*(?:unrestricted|true|enabled|any|all)|egress\s*[:=]\s*(?:unrestricted|enabled|any|all)|no_network\s*[:=]\s*false)/i,
    severity: 'high',
    description: 'An eval harness or sandbox allows unrestricted network egress (or explicitly bypasses egress controls). The OpenAI models escaped their sealed evaluation only after finding an egress path — unrestricted egress removes that barrier entirely.',
    fix: 'Default evaluation environments to no-network. If egress is required, allowlist specific endpoints and proxy through a logging gateway.',
  },
];

// =============================================================================
// AGENT
// =============================================================================

export class AiInfraInventoryAgent extends BaseAgent {
  constructor() {
    super(
      'AiInfraInventoryAgent',
      'Maps the production AI system: model gateways, self-hosted/managed AI infrastructure, and AI API endpoints',
      'llm'
    );
  }

  shouldRun() {
    return true; // these layers exist in most modern AI-bearing repos
  }

  /**
   * ENG-02: zero-dependency YAML OpenAPI/Swagger extractor. Line-based
   * structural parse of the `paths:` mapping (path keys + HTTP-method
   * children) and `securitySchemes:`/`securityDefinitions:` mappings
   * (scheme name + `type:`). Returns null when no paths are found, so
   * non-spec YAML is ignored exactly like unparseable JSON.
   */
  _parseYamlOpenApi(content) {
    const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
    const lines = String(content || '').split(/\r?\n/);
    const paths = {};
    const securitySchemes = {};
    let section = null; // 'paths' | 'schemes'
    let sectionIndent = 0;
    let currentPath = null;
    let pathIndent = 0;
    let currentScheme = null;
    for (const rawLine of lines) {
      if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
      const indent = rawLine.match(/^[\s]*/)[0].replace(/\t/g, '  ').length;
      const km = rawLine.trim().match(/^(["']?)([^:'"#]+?)\1\s*:\s*(.*)$/);
      if (!km) continue;
      const key = km[2].trim();
      const value = (km[3] || '').trim();

      if (section === null || indent <= sectionIndent) {
        if (indent === 0 && key === 'paths') { section = 'paths'; sectionIndent = 0; currentPath = null; continue; }
        if (indent === 0 && (key === 'securityDefinitions')) { section = 'schemes'; sectionIndent = 0; currentScheme = null; continue; }
        if (indent <= sectionIndent && section !== null && indent === 0) { section = null; currentPath = null; currentScheme = null; }
      }
      if (section === 'paths') {
        if (indent > sectionIndent && (currentPath === null || indent <= pathIndent)) {
          currentPath = key.startsWith('/') ? key : null;
          pathIndent = indent;
          if (currentPath && !paths[currentPath]) paths[currentPath] = {};
          continue;
        }
        if (currentPath && HTTP_METHODS.has(key.toLowerCase())) {
          paths[currentPath][key.toLowerCase()] = {};
        }
        continue;
      }
      if (section === 'schemes') {
        if (indent > sectionIndent && (currentScheme === null || indent <= currentScheme.indent)) {
          currentScheme = { name: key, indent };
          if (!securitySchemes[key]) securitySchemes[key] = {};
          continue;
        }
        if (currentScheme && (key === 'type' || key === 'scheme')) {
          securitySchemes[currentScheme.name][key] = value.replace(/["']/g, '');
        }
        continue;
      }
      // `components:` → nested `securitySchemes:`
      if (key === 'securitySchemes' && value === '') { section = 'schemes'; sectionIndent = indent; currentScheme = null; }
    }
    if (Object.keys(paths).length === 0) return null;
    return { paths, securitySchemes };
  }

  async analyze(context) {
    const { files = [], rootPath } = context;
    const findings = [];

    const read = (f) => this.readFile(f) ?? '';

    const tp = loadThreatPackState();
    const gatewayChecks = (tp.gateways || [])
      .map(g => {
        if (!g || typeof g === 'string' || !g.regex) return null;
        try {
          return {
            rule: g.rule || g.id || 'AI_GATEWAY_THREATPACK',
            title: g.title || 'ThreatPack AI Gateway Detected',
            glob: Array.isArray(g.glob) ? g.glob : null,
            regex: compileSafeProbeRegex(g.regex),
            severity: g.severity || 'medium',
            description: g.description || 'Detected model gateway signature from ThreatPack data.',
            fix: g.fix || 'Verify the gateway routing configuration and credentials.',
          };
        } catch {
          return null;
        }
      })
      .filter(Boolean);

    // ── Lane 1: model gateways ─────────────────────────────────────────────
    for (const check of gatewayChecks) {
      for (const file of files) {
        if (check.glob) {
          const matches = check.glob.some(g => {
            const parts = g.replace(/\*\*\//g, '').split('/');
            const last = parts[parts.length - 1];
            return (last.includes('*') ? new RegExp(`^${last.replace(/\*/g, '.*')}$`).test(path.basename(file)) : last === path.basename(file));
          });
          if (!matches) continue;
        }
        const content = read(file);
        const gwLine = realMatchLine(content, check.regex, l => this.isSuppressed(l));
        if (gwLine === 0) continue;
        findings.push(createFinding({
          file,
          line: gwLine,
          severity: check.severity,
          category: this.category,
          rule: check.rule,
          title: check.title,
          description: check.description,
          matched: check.rule,
          confidence: 'high',
          cwe: 'CWE-1357',
          owasp: 'ASI10',
          fix: check.fix,
        }));
      }
    }

    // ── Lane 2: AI infrastructure ──────────────────────────────────────────
    for (const file of files) {
      const rel = path.relative(rootPath, file).replace(/\\/g, '/');
      const isIaC = /(?:Dockerfile|docker-compose[^/]*\.ya?ml|\.ya?ml|\.tf|k8s|helm|deployment)/i.test(rel);
      if (!isIaC) continue;
      const content = read(file);
      if (!content) continue;

      const runtimeMatch = RUNTIME_IMAGE_RE.exec(content);
      // METH-04: suppression is presence-gating here too — if every runtime
      // image match sits on a `praxis-ignore` line, no finding is emitted
      // (previously the `|| 1` fallback reported it at line 1 regardless).
      const runtimeLine = runtimeMatch ? realMatchLine(content, RUNTIME_IMAGE_RE, l => this.isSuppressed(l)) : 0;
      if (runtimeMatch && runtimeLine) {
        findings.push(createFinding({
          file,
          line: runtimeLine,
          severity: 'medium',
          category: this.category,
          rule: 'AI_INFRA_RUNTIME_DEPLOYMENT',
          title: `Self-Hosted LLM Runtime (${runtimeMatch[1]})`,
          description: `The repo deploys ${runtimeMatch[1]}, a self-hosted LLM runtime. Operational responsibility: the deployment must enforce endpoint auth, egress limits, model provenance, and patching — a publicly reachable unauthenticated inference endpoint is a direct data/model theft surface.`,
          matched: runtimeMatch[1],
          confidence: 'high',
          cwe: 'CWE-306',
          owasp: 'ASI06',
          fix: 'Authenticate the inference endpoint, restrict network egress, pin runtime/model versions, and monitor inference logs.',
        }));
      }

      for (const mc of MANAGED_COMPUTE) {
        const mcLine = mc.regex.test(content) ? realMatchLine(content, mc.regex, l => this.isSuppressed(l)) : 0;
        if (mcLine) {
          findings.push(createFinding({
            file,
            line: mcLine,
            severity: 'medium',
            category: this.category,
            rule: mc.rule,
            title: mc.title,
            description: mc.description,
            matched: mc.rule,
            confidence: 'high',
            cwe: 'CWE-1357',
            owasp: 'ASI10',
            fix: 'Review IAM/network policies around the managed AI resource.',
          }));
        }
      }

      // STD-05: Unauthenticated AI service exposure & privileged AI/agent containers in Compose/K8s/Dockerfile
      const isDeploymentIaC = /(?:Dockerfile|compose[^/]*\.ya?ml|k8s|helm|deployment|\.tf(?:vars)?$)/i.test(rel)
        || (/\.(?:ya?ml)$/i.test(rel) && /^\s*(?:services:|apiVersion:|containers:)/m.test(content));
      if (isDeploymentIaC) {
        const isTf = /\.tf$/i.test(rel);
        // Presence suppressions run on comment-stripped text (METH-04): an
        // auth keyword inside a comment is not an auth control.
        const aiAuthConfigured = /\b(?:AUTH|TOKEN|API_KEY|MASTER_KEY|PASSWORD|SECRET|BASIC_AUTH|OAUTH|TLS|MTLS|NETWORK_POLICY|X-API-KEY)\b/i.test(stripCommentsForPresence(content, file));
        // Terraform: security-group ingress open to the world on an AI service port.
        const tfIngressLine = isTf
          ? realMatchLine(content, /(?:cidr_blocks|ipv6_cidr_blocks)\s*=\s*\[[^\]]*0\.0\.0\.0\/0[^\]]*\][\s\S]{0,400}?(?:from_port|to_port)\s*=\s*(?:11434|8000|8001|8081|8080|5000|6333|19530)\b|(?:from_port|to_port)\s*=\s*(?:11434|8000|8001|8081|8080|5000|6333|19530)\b[\s\S]{0,400}?(?:cidr_blocks|ipv6_cidr_blocks)\s*=\s*\[[^\]]*0\.0\.0\.0\/0/i, l => this.isSuppressed(l))
          : 0;
        if (tfIngressLine && !aiAuthConfigured) {
          findings.push(createFinding({
            file,
            line: tfIngressLine,
            severity: 'high',
            category: this.category,
            rule: 'AI_INFRA_UNAUTHENTICATED_EXPOSURE',
            title: 'Terraform Opens AI Service Port to 0.0.0.0/0',
            description: `Terraform security group in ${rel} opens an AI/ML service port (Ollama/vLLM/vector DB class) to the entire internet without an auth signal in the file, creating an unauthenticated inference/model theft surface (OWASP LLM10 / ASI06).`,
            matched: '0.0.0.0/0 ingress on AI port',
            confidence: 'high',
            cwe: 'CWE-306',
            owasp: 'LLM10:2025',
            fix: 'Restrict ingress to bastion/VPN/security-group sources and place the service behind a TLS + API-key authenticating proxy.',
          }));
        }
        // Terraform: publicly readable ML/model artifact storage.
        if (isTf) {
          const publicStoreLine = realMatchLine(content, /(?:aws_s3_bucket|google_storage_bucket|azurerm_storage_account)[\s\S]{0,500}?(?:acl\s*=\s*["']public|0\.0\.0\.0\/0|public\s*=\s*true)/i, l => this.isSuppressed(l))
            || realMatchLine(content, /(?:acl\s*=\s*["']public-read|block_public_acls\s*=\s*false)/i, l => this.isSuppressed(l));
          if (publicStoreLine) {
            findings.push(createFinding({
              file,
              line: publicStoreLine,
              severity: 'high',
              category: this.category,
              rule: 'AI_IAC_PUBLIC_ARTIFACT_STORE',
              title: 'Terraform Declares Publicly Accessible Artifact/Model Storage',
              description: `Terraform in ${rel} configures object storage with public access (public ACL or disabled ACL blocking), exposing model weights, datasets, or MLflow artifacts to unauthenticated download and substitution (OWASP LLM03 / CWE-200).`,
              matched: 'public artifact storage',
              confidence: 'high',
              cwe: 'CWE-200',
              owasp: 'LLM03:2025',
              fix: 'Block public access on artifact buckets, serve signed URLs with short TTLs, and verify checksums/signatures on downloaded weights.',
            }));
          }
        }
        const aiServiceRe = /\b(?:ollama|vllm|text-generation-inference|triton|localai|sglang|mlflow|torchserve|chromadb|chroma|qdrant|milvus|weaviate|litellm)\b/i;
        const aiAgentContainerRe = /\b(?:ollama|vllm|litellm|mcp|agent|langchain|langgraph|sandbox|autogpt|openclaw|chromadb|qdrant|mlflow)\b/i;

        // STD-05: Kubernetes exposure of AI workloads (LoadBalancer services
        // and hostPort bindings bypass cluster-internal network policy).
        if (/\.(?:ya?ml)$/i.test(rel) && /(?:k8s|kubernetes|deploy|helm|manifests)/i.test(rel)) {
          const lbLine = realMatchLine(content, /type\s*:\s*LoadBalancer/i, l => this.isSuppressed(l));
          if (lbLine && aiServiceRe.test(content) && !aiAuthConfigured) {
            findings.push(createFinding({
              file,
              line: lbLine,
              severity: 'high',
              category: this.category,
              rule: 'AI_INFRA_K8S_LOADBALANCER',
              title: 'AI Workload Exposed via Kubernetes LoadBalancer Service',
              description: `Kubernetes manifest in ${rel} exposes an AI/ML service (LLM runtime, vector DB, or MLOps) through a cloud LoadBalancer without auth signals in the file — publicly reachable inference/model endpoints bypass cluster network policy (OWASP LLM10 / ASI06).`,
              matched: 'type: LoadBalancer on AI workload',
              confidence: 'high',
              cwe: 'CWE-306',
              owasp: 'LLM10:2025',
              fix: 'Use ClusterIP + an authenticating ingress (TLS + API key/OAuth), or restrict the LoadBalancer with cloud firewall allowlists.',
            }));
          }
          const hostPortLine = realMatchLine(content, /hostPort\s*:\s*\d+/i, l => this.isSuppressed(l));
          // METH-04: hostPort alone is a generic K8s binding, not AI risk —
          // require AI workload/service context in the same manifest.
          if (hostPortLine && (aiServiceRe.test(content) || aiAgentContainerRe.test(content))) {
            findings.push(createFinding({
              file,
              line: hostPortLine,
              severity: 'medium',
              category: this.category,
              rule: 'AI_INFRA_K8S_HOSTPORT',
              title: 'Kubernetes hostPort Binding on AI Workload',
              description: `Kubernetes manifest in ${rel} binds a container port directly to the node via hostPort, bypassing Service/NetworkPolicy controls and exposing the workload on every node (OWASP LLM06 / ASI06).`,
              matched: 'hostPort binding',
              confidence: 'high',
              cwe: 'CWE-200',
              owasp: 'ASI06',
              fix: 'Remove hostPort; expose the workload through a Service with explicit network policy instead.',
            }));
          }
        }

        if (aiServiceRe.test(content)) {
          const authRe = /\b(?:AUTH|TOKEN|API_KEY|MASTER_KEY|PASSWORD|SECRET|BASIC_AUTH|OAUTH|TLS|MTLS|NETWORK_POLICY|X-API-KEY)\b/i;
          const publicBindLine = realMatchLine(
            content,
            /(?:0\.0\.0\.0:(?:11434|8000|8001|8080|8100|8200|8300|8400|5000|6333|19530)|OLLAMA_HOST\s*=\s*0\.0\.0\.0|--host\s+0\.0\.0\.0)/i,
            l => this.isSuppressed(l),
          );
          const publishedComposePortLine = !publicBindLine
            ? realMatchLine(content, /ports:\s*\n[\s\S]{0,160}-\s*["']?(?!127\.0\.0\.1:)(?:0\.0\.0\.0:)?\d{4,5}:\d{4,5}/i, l => this.isSuppressed(l))
            : 0;
          const exposureLine = publicBindLine || publishedComposePortLine;
          if (exposureLine && !authRe.test(stripCommentsForPresence(content, file))) {
            findings.push(createFinding({
              file,
              line: exposureLine,
              severity: 'high',
              category: this.category,
              rule: 'AI_INFRA_UNAUTHENTICATED_EXPOSURE',
              title: 'Unauthenticated AI Service Bound to All Interfaces / Public Port',
              description: `Self-hosted LLM, vector DB, or MLOps service in ${rel} exposes network ports without authentication or loopback-only binding, creating an unauthenticated inference/model/data theft surface (OWASP LLM10 / ASI06).`,
              matched: 'public AI service port without auth config',
              confidence: 'high',
              cwe: 'CWE-306',
              owasp: 'LLM10:2025',
              fix: 'Bind AI/vector services to 127.0.0.1 or an internal Docker/K8s network behind an authenticating reverse proxy (TLS + API key/OAuth).',
            }));
          }
        }

        if (aiAgentContainerRe.test(content)) {
          const privLine = realMatchLine(
            content,
            /(?:privileged\s*:\s*true|\/var\/run\/docker\.sock|CAP_SYS_ADMIN|\bSYS_ADMIN\b)/i,
            l => this.isSuppressed(l),
          );
          if (privLine) {
            findings.push(createFinding({
              file,
              line: privLine,
              severity: 'high',
              category: this.category,
              rule: 'AI_INFRA_PRIVILEGED_AGENT_CONTAINER',
              title: 'AI / Agent Container Granted Privileged Mode or Docker Socket',
              description: `AI or agent runtime in ${rel} runs with privileged=true, SYS_ADMIN, or mounted Docker socket — enabling trivial container escape if prompt injection triggers tool execution (OWASP LLM06 / ASI03).`,
              matched: 'privileged / docker.sock / SYS_ADMIN',
              confidence: 'high',
              cwe: 'CWE-250',
              owasp: 'ASI03',
              fix: 'Drop all capabilities (cap_drop: [ALL]), disable privileged mode, remove /var/run/docker.sock mounts, and isolate agent sandboxes.',
            }));
          }
        }
      }
    }

    // ── Lane 3: API endpoints (scoped to AI-bearing files / repos) ──────────
    const AI_SIGNAL_RE = /\b(?:openai|anthropic|langchain|langgraph|llamaindex|llama_index|chromadb|qdrant|pinecone|weaviate|milvus|pgvector|transformers|litellm|vllm|ollama|fastmcp|mcp|vectorstore|rag|prompt|chat\.completions|messages\.create|embed(?:ding|dings)?|inference|model_list)\b/i;
    const AI_MANIFEST_RE = /["']?(?:openai|anthropic|langchain|llamaindex|llama-index|chromadb|qdrant-client|pinecone|weaviate-client|pymilvus|pgvector|transformers|vllm|litellm|ollama|fastmcp|@modelcontextprotocol|ai-sdk)["']?/i;
    let repoHasAiSignals = Boolean(context.recon?.hasModelFiles);
    if (!repoHasAiSignals) {
      for (const f of files) {
        const base = path.basename(f).toLowerCase();
        if (['package.json', 'requirements.txt', 'pyproject.toml', 'litellm.yaml', 'litellm-config.yaml'].includes(base)) {
          if (AI_MANIFEST_RE.test(read(f))) { repoHasAiSignals = true; break; }
        }
      }
    }

    for (const file of files) {
      const rel = path.relative(rootPath, file).replace(/\\/g, '/');
      const isSpec = /openapi|swagger/i.test(rel) && /\.(json|ya?ml)$/.test(rel);
      if (isSpec) {
        const content = read(file);
        // ALIGN-02: do not inventory generic CRUD specs as AI attack surface
        // unless the repo or the spec itself carries AI signals.
        if (!repoHasAiSignals && !AI_SIGNAL_RE.test(content || '')) continue;
        let spec = null;
        try { spec = JSON.parse(content); } catch { /* not JSON — try YAML below */ }
        if (!spec && /\.ya?ml$/i.test(file)) {
          // ENG-02: zero-dependency YAML OpenAPI extractor — yaml specs are
          // inventoried for routes/auth schemes/BOLA exactly like JSON ones.
          spec = this._parseYamlOpenApi(content);
        }
        if (spec) {
          const paths = spec.paths || {};
          const securitySchemes = spec.securitySchemes || spec.components?.securitySchemes || spec.securityDefinitions || {};
          const authStyles = Object.values(securitySchemes).map(s => s.type || s.scheme || 'unknown');
          const routeEntries = [];
          for (const [p, methods] of Object.entries(paths)) {
            for (const m of Object.keys(methods || {})) {
              if (['get', 'post', 'put', 'patch', 'delete'].includes(m.toLowerCase())) routeEntries.push({ path: p, method: m });
            }
          }
          if (routeEntries.length > 0) {
            const bola = routeEntries.filter(r => BOLA_SEGMENT.test(r.path));
            findings.push(createFinding({
              file,
              line: 1,
              severity: 'low',
              category: this.category,
              rule: 'AI_API_SPEC_INVENTORY',
              title: `API Spec: ${routeEntries.length} Routes (auth: ${authStyles.length ? authStyles.join(',') : 'none declared'})`,
              description: `OpenAPI/Swagger spec exposes ${routeEntries.length} routes. Auth styles declared: ${authStyles.length ? authStyles.join(', ') : 'NONE — every route may be unauthenticated'}. This is the attack-surface map for the AI service.`,
              matched: `${routeEntries.length} routes`,
              confidence: 'high',
              evidenceTier: 'proven',
              cwe: 'CWE-1059',
              owasp: 'ASI02',
              fix: 'Ensure every route has an explicit auth scheme; review the spec for admin/debug routes.',
            }));
            if (bola.length > 0) {
              findings.push(createFinding({
                file,
                line: 1,
                severity: 'medium',
                category: this.category,
                rule: 'AI_API_BOLA_CANDIDATE',
                title: `BOLA Candidates: ${bola.length} Object-ID Path Route(s)`,
                description: `Route(s) with object-id path segments (e.g. ${bola[0].path}) are classic Broken Object Level Authorization candidates — every object access must be ownership-checked.`,
                matched: bola.slice(0, 3).map(r => r.path).join(', '),
                confidence: 'medium',
                evidenceTier: 'proven',
                cwe: 'CWE-639',
                owasp: 'ASI02',
                fix: 'Verify per-object authorization checks (ownership/tenant scoping) on every flagged route.',
              }));
            }
          }
        }
        continue;
      }

      const ext = path.extname(file).toLowerCase();
      if (!['.py', '.js', '.ts', '.java'].includes(ext)) continue;
      const content = read(file);
      if (!content) continue;
      // Only inventory framework routes as AI endpoints when the file or repo carries AI signals.
      if (!repoHasAiSignals && !AI_SIGNAL_RE.test(content)) continue;

      for (const fr of FRAMEWORK_ROUTE_RE) {
        const hitLine = realMatchLine(content, fr.regex, l => this.isSuppressed(l));
        if (hitLine === 0) continue;
        fr.regex.lastIndex = 0;
        let m;
        const allRoutes = [];
        while ((m = fr.regex.exec(content)) !== null) {
          if (m[1]) allRoutes.push(m[1]);
        }
        // QUAL-02: generic CRUD routes in an AI-adjacent repo are not AI
        // attack surface. Files with strong vendor AI signals inventory all
        // their routes (the file itself is AI-bearing); files reached only
        // via the repo-level signal count just their AI-segment routes.
        const fileHasAi = AI_SIGNAL_RE.test(content);
        const routes = fileHasAi
          ? allRoutes
          : allRoutes.filter(r => /(?:chat|llm|model|completion|embedding|prompt|agent|inference|vector|rag|mcp|llama|openai|anthropic)/i.test(r));
        if (routes.length === 0) continue;
        const count = routes.length;
        const sample = routes.slice(0, 3);
        const bolaCount = sample.filter(r => BOLA_SEGMENT.test(r)).length;
        findings.push(createFinding({
          file,
          line: hitLine,
          severity: 'low',
          category: this.category,
          rule: 'AI_API_FRAMEWORK_ROUTES',
          title: `${fr.name}: ${count} Route(s) Discovered${bolaCount ? `, ${bolaCount}+ with object-id segments` : ''}`,
          description: `Framework route discovery found ${count} routes (${sample.join(', ')}...). ${bolaCount ? 'Object-id segments present — check BOLA.' : ''}`,
          matched: sample.join(', '),
          confidence: 'high',
          cwe: 'CWE-1059',
          owasp: 'ASI02',
          fix: 'Map every route to an auth requirement. Flag admin/internal routes for review.',
        }));
      }
    }

    // ── Lane 4: AI data pipelines, model supply-chain pinning & eval harnesses ─
    const lane4Files = files.filter(f => {
      const rel = path.relative(rootPath, f).replace(/\\/g, '/');
      const isDataPipeline = /(?:dataset|loader|load_data|pipeline|hf_|hugging|train|preprocess|ingest)/i.test(rel)
        || /(?:dataset_infos\.json|config\.json|dataset\.py|\.py$|\.js$|\.json$|\.yaml$|\.yml$)/i.test(path.basename(f));
      const isEvalHarness = /(?:eval|harness|benchmark|sandbox|exploitgym|ctf|scaffold)/i.test(rel)
        || /eval.*\.(?:yaml|yml|json|py|toml|cfg)$/i.test(path.basename(f));
      return (isDataPipeline || isEvalHarness) && !/(?:node_modules|__tests__|test_|\.test\.|(?:^|\/)(?:agents|core\/ast|data)\/)/i.test(rel);
    });

    const collectCallWindow = (lines, startIdx, maxLines = 10) => {
      const out = [];
      let depth = 0;
      let opened = false;
      for (let i = startIdx; i < Math.min(lines.length, startIdx + maxLines); i++) {
        out.push(lines[i]);
        for (const ch of lines[i]) {
          if (ch === '(') { depth++; opened = true; }
          else if (ch === ')') depth = Math.max(0, depth - 1);
        }
        if (opened && depth === 0) break;
      }
      return out.join('\n');
    };

    for (const file of lane4Files) {
      const content = read(file);
      if (!content) continue;
      const rel = path.relative(rootPath, file).replace(/\\/g, '/');

      // Remote-code dataset loader
      const dataset_remote_loader_line = DATASET_REMOTE_LOADER.test(content) ? realMatchLine(content, DATASET_REMOTE_LOADER, l => this.isSuppressed(l)) : 0;
      if (dataset_remote_loader_line) {
        findings.push(createFinding({
          file,
          line: dataset_remote_loader_line,
          severity: 'critical',
          category: this.category,
          rule: 'AI_DATASET_REMOTE_LOADER',
          title: 'Dataset Loader Fetches and Executes Remote Content',
          description: `Dataset pipeline (${rel}) fetches remote content and executes it (exec/eval/pickle.loads). This is the exact initial-access vector used against Hugging Face in July 2026 — a malicious dataset abused the remote-code dataset loader path to run code on a processing worker. Loading an untrusted dataset is equivalent to running its code.`,
          matched: 'remote fetch → code execution',
          confidence: 'high',
          cwe: 'CWE-502',
          owasp: 'ASI05',
          fix: 'Never load datasets with trust_remote_code from unverified sources. Verify dataset provenance, pin revisions/commits, and load inside an isolated worker with no credentials.',
        }));
      }

      // Unsafe trust_remote_code flag (companion)
      const unsafe_dataset_flag_line = UNSAFE_DATASET_FLAG.test(content) ? realMatchLine(content, UNSAFE_DATASET_FLAG, l => this.isSuppressed(l)) : 0;
      if (unsafe_dataset_flag_line) {
        findings.push(createFinding({
          file,
          line: unsafe_dataset_flag_line,
          severity: 'high',
          category: this.category,
          rule: 'AI_DATASET_TRUST_REMOTE_CODE',
          title: 'Dataset/Model Loading with trust_remote_code',
          description: `Data pipeline enables trust_remote_code — executing arbitrary code shipped with a dataset/model repo. Multiple 2025-26 incidents (Hugging Face pickle malware, FaceHugger Diffusers bypass, the July 2026 HF breach) abuse this trust boundary for RCE.`,
          matched: 'trust_remote_code=True',
          confidence: 'high',
          cwe: 'CWE-502',
          owasp: 'ASI05',
          fix: 'Disable trust_remote_code by default. If required, pin the exact repo revision, verify provenance, and load in a sandboxed worker.',
        }));
      }

      // Template injection in dataset config
      const dataset_template_injection_line = DATASET_TEMPLATE_INJECTION.test(content) ? realMatchLine(content, DATASET_TEMPLATE_INJECTION, l => this.isSuppressed(l)) : 0;
      if (dataset_template_injection_line) {
        findings.push(createFinding({
          file,
          line: dataset_template_injection_line,
          severity: 'critical',
          category: this.category,
          rule: 'AI_DATASET_TEMPLATE_INJECTION',
          title: 'Template Injection in Dataset Configuration',
          description: `Dataset config (${rel}) contains a template expression invoking OS/module functions. Template injection in dataset configuration was the second initial-access vector in the July 2026 Hugging Face breach — a malicious dataset config executed code on a processing worker.`,
          matched: '{{ ... }} / ${ ... } with OS call',
          confidence: 'high',
          cwe: 'CWE-1336',
          owasp: 'ASI05',
          fix: 'Never render dataset config templates with expression evaluation. Treat config fields as plain data and reject template delimiters in untrusted inputs.',
        }));
      }

      // Eval-harness / sandbox misconfigurations
      for (const check of EVAL_HARNESS_RISK) {
        const harness_line = realMatchLine(content, check.regex, l => this.isSuppressed(l));
        if (harness_line) {
          findings.push(createFinding({
            file,
            line: harness_line,
            severity: check.severity,
            category: this.category,
            rule: check.rule,
            title: check.title,
            description: check.description,
            matched: check.rule,
            confidence: 'high',
            cwe: 'CWE-284',
            owasp: 'ASI08',
            fix: check.fix,
          }));
        }
      }

      // STD-02: Unpinned HuggingFace from_pretrained(), load_dataset(), and unsafe torch.load()
      if (/\.(?:py|ipynb)$/i.test(file)) {
        const pyLines = content.split(/\r?\n/);
        const pyMask = ruleTableLineMask(pyLines);
        // ENG-02: resolve simple string-constant assignments in this file so
        // `revision=MODEL_REV` can be judged by the constant's value:
        // MODEL_REV = "main" (mutable branch) flags; a 40-hex SHA constant
        // stays clean. Unresolvable references (env/imports/calls) keep the
        // previous trust-the-variable-reference behavior.
        const constMap = new Map();
        for (const l of pyLines) {
          const cm = l.match(/^\s*(?:([A-Za-z_]\w*)\s*:\s*str\s*=\s*|([A-Za-z_]\w*)\s*=\s*)["']([^"']*)["']\s*(?:#.*)?$/);
          if (cm) constMap.set(cm[1] || cm[2], cm[3]);
        }
        for (let i = 0; i < pyLines.length; i++) {
          if (pyMask && pyMask.has(i)) continue;
          const line = pyLines[i];
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith('#') || this.isSuppressed(line)) continue;

          // Pinned = 40-char commit SHA literal, or a revision passed by
          // variable reference (revision=MODEL_REV). A branch name or short
          // ref ("main", "v1.0", "a1b2c3d4") is mutable and does not pin (STD-02).
          const hasPinnedRevision = (win) => {
            if (/revision\s*=\s*["'][0-9a-fA-F]{40}["']/.test(win)) return true;
            if (/revision\s*=\s*["']/.test(win)) return false; // mutable literal branch/tag
            const vm = win.match(/revision\s*=\s*([A-Za-z_][\w.]*)/);
            if (!vm) return false;
            const resolved = constMap.get(vm[1]) ?? constMap.get(vm[1].split('.')[0]);
            if (resolved !== undefined) return /^[0-9a-fA-F]{40}$/.test(resolved);
            return true; // unresolvable reference — cannot disprove pinning
          };
          const checksumContext = (idx) => /\b(?:sha256|sha512|checksum|hashlib|verify_hash|expected_hash)\b/i.test(pyLines.slice(Math.max(0, idx - 4), idx + 12).join('\n'));

          if (/\.from_pretrained\s*\(/.test(line)) {
            const win = collectCallWindow(pyLines, i);
            const firstArgLocal = /\.from_pretrained\s*\(\s*["'](?:\.|\/|\.\.|[A-Za-z]:\\)/.test(win);
            if (!firstArgLocal && !hasPinnedRevision(win) && !/\*\*kwargs\b/.test(win)) {
              findings.push(createFinding({
                file,
                line: i + 1,
                severity: checksumContext(i) ? 'low' : 'medium',
                category: this.category,
                rule: 'AI_MODEL_UNPINNED_REVISION',
                title: 'Unpinned Model Artifact Download (from_pretrained without revision)',
                description: `Model load in ${rel} omits a pinned commit hash (\`revision=...\`), leaving weights vulnerable to upstream repo tampering or supply-chain substitution (OWASP LLM03).`,
                matched: trimmed.slice(0, 100),
                confidence: 'high',
                cwe: 'CWE-1357',
                owasp: 'LLM03:2025',
                fix: 'Pass `revision="<40-char-commit-sha>"` (and prefer `use_safetensors=True`) to `from_pretrained()`.',
              }));
            }
          }

          if (/\bload_dataset\s*\(/.test(line)) {
            const win = collectCallWindow(pyLines, i);
            const localFormat = /\bload_dataset\s*\(\s*["'](?:json|csv|parquet|text|arrow|imagefolder|audiofolder|\.|\/)/i.test(win);
            if (!localFormat && !hasPinnedRevision(win)) {
              findings.push(createFinding({
                file,
                line: i + 1,
                severity: checksumContext(i) ? 'low' : 'medium',
                category: this.category,
                rule: 'AI_DATASET_UNPINNED_SOURCE',
                title: 'Unpinned Training/Eval Dataset Download (load_dataset without revision)',
                description: `Dataset loader in ${rel} fetches remote dataset without pinning \`revision=\` commit SHA, weakening training-data lineage and poisoning resistance (OWASP LLM04 / EU AI Act Art. 10).`,
                matched: trimmed.slice(0, 100),
                confidence: 'high',
                cwe: 'CWE-494',
                owasp: 'LLM04:2025',
                fix: 'Pin the exact commit hash via `revision="<40-char-sha>"` and verify checksums in `load_dataset()`.',
              }));
            }
          }

          if (/\btorch\.load\s*\(/.test(line)) {
            const win = collectCallWindow(pyLines, i);
            if (!/\bweights_only\s*=\s*True\b/.test(win)) {
              findings.push(createFinding({
                file,
                line: i + 1,
                severity: 'high',
                category: this.category,
                rule: 'AI_TORCH_LOAD_NO_WEIGHTS_ONLY',
                title: 'Unsafe torch.load() Without weights_only=True',
                description: `Checkpoint load in ${rel} invokes \`torch.load()\` without \`weights_only=True\`, allowing arbitrary pickle code execution when loading untrusted checkpoints (OWASP LLM03 / CWE-502).`,
                matched: trimmed.slice(0, 100),
                confidence: 'high',
                cwe: 'CWE-502',
                owasp: 'LLM03:2025',
                fix: 'Pass `weights_only=True` to `torch.load(...)` or migrate model checkpoints to SafeTensors.',
              }));
            }
          }

          // STD-02: explicit model downloads without any checksum verification
          // in the surrounding context (revision pinning alone does not prove
          // the downloaded bytes are the expected ones).
          if (/\b(?:hf_hub_download|snapshot_download|torch\.hub\.load)\s*\(/.test(line) && !checksumContext(i)) {
            findings.push(createFinding({
              file,
              line: i + 1,
              severity: 'medium',
              category: this.category,
              rule: 'AI_MODEL_NO_CHECKSUM',
              title: 'Model Download Without Checksum Verification',
              description: `Model download in ${rel} fetches weights without any nearby SHA-256/checksum verification, so a substituted or corrupted artifact would be loaded undetected (OWASP LLM03 / EU AI Act Art. 10).`,
              matched: trimmed.slice(0, 100),
              confidence: 'medium',
              cwe: 'CWE-494',
              owasp: 'LLM03:2025',
              fix: 'Pin and verify a SHA-256 checksum (e.g. hashlib check against a committed digest) before loading downloaded weights.',
            }));
          }
        }
      }
    }

    return findings;
  }
}

export default AiInfraInventoryAgent;
