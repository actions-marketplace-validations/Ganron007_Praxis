/**
 * SSRFProber Agent
 * =================
 *
 * Detects Server-Side Request Forgery vulnerabilities.
 * The fastest-growing attack vector (452% surge in 2025).
 *
 * Checks: user input in URL construction, webhook validation,
 * cloud metadata access, DNS rebinding, protocol smuggling.
 */

import path from 'path';
import { BaseAgent } from './base-agent.js';
import { DataflowAnalyzer } from '../core/ast/dataflow.js';

export const PATTERNS = [
  {
    rule: 'SSRF_USER_URL_FETCH',
    title: 'SSRF: User Input in fetch()',
    languages: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    regex: /(?<!def\s+|function\s+)\bfetch\s*\(\s*(?:req\.|request\.|ctx\.|query|params|body|input|url|data)/g,
    severity: 'critical',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'User-controlled URL passed to fetch() enables SSRF. Validate against an allowlist.',
    fix: 'Validate URL against allowlist: new URL(input).hostname must match allowed hosts',
  },
  {
    rule: 'SSRF_USER_URL_AXIOS',
    title: 'SSRF: User Input in axios/got/http',
    regex: /(?:axios|got|http|https|request|superagent|node-fetch|undici)(?:\.get|\.post|\.put|\.delete|\.request|\s*\()\s*\(\s*(?:req\.|request\.|ctx\.|query|params|body|input|url|data)/g,
    severity: 'critical',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'User-supplied URL in HTTP client enables SSRF. Validate and restrict to public IPs.',
    fix: 'Parse URL, block private IPs (127.0.0.1, 10.x, 172.16-31.x, 169.254.x), block file:// protocol',
  },
  {
    rule: 'SSRF_URL_TEMPLATE',
    title: 'SSRF: Template Literal in URL',
    regex: /(?:fetch|axios|got|http\.get|https\.get)\s*\(\s*`[^`]*\$\{(?:req\.|request\.|ctx\.|query|params|body|input)/g,
    severity: 'critical',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'User input interpolated into URL for HTTP request enables SSRF.',
    fix: 'Validate and sanitize the URL before making the request',
  },
  {
    rule: 'SSRF_WEBHOOK_URL',
    title: 'SSRF: Unvalidated Webhook URL',
    regex: /webhook[_-]?url\s*[:=]\s*(?:req\.|request\.|ctx\.|body|query|params|input)/gi,
    severity: 'high',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'Accepting user-supplied webhook URLs without validation enables SSRF.',
    fix: 'Validate webhook URL: must be HTTPS, public IP, not cloud metadata endpoint',
  },
  {
    rule: 'SSRF_CLOUD_METADATA',
    title: 'SSRF: Cloud Metadata Endpoint Access',
    regex: /169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200/g,
    severity: 'critical',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'Cloud metadata endpoint in code. If URL is user-controlled, this enables credential theft.',
    fix: 'Block metadata IPs in URL validation. Use IMDSv2 on AWS (requires token header).',
  },
  {
    rule: 'SSRF_INTERNAL_IP',
    title: 'SSRF: Internal IP Pattern',
    // METH-03: require outbound-URL context (http(s):// URL literal or an
    // HTTP client call on the same line). Bare literals in bind/listen/
    // host-default/env-default config and allowlists are not SSRF surface;
    // cloud-metadata literals inside URLs still match here and via
    // SSRF_CLOUD_METADATA above. No taint requirement.
    regex: /(?:https?:\/\/[^\s"'`]*?(?:169\.254\.169\.254|100\.100\.100\.200|127\.0\.0\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)|(?:fetch|axios|requests\.(?:get|post|put|delete|head|request)|httpx\.(?:get|post|request)|urllib\.request\.urlopen|urlopen|https?\.(?:get|post|request)|client\.(?:get|post|request))[^\n;]{0,160}(?:169\.254\.169\.254|127\.0\.0\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+))/g,
    severity: 'medium',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    confidence: 'low',
    description: 'Internal/private IP literal inside an outbound URL or HTTP client call. Verify it is not reachable via user-controlled URLs. Bare bind/listen/host defaults are intentionally not flagged.',
    fix: 'Block private IP ranges in URL validation for user-supplied URLs',
  },
  {
    rule: 'SSRF_REDIRECT_FOLLOW',
    title: 'SSRF: HTTP Client Follows Redirects',
    regex: /(?:follow|maxRedirects|redirect)\s*:\s*(?:true|\d{2,})/g,
    severity: 'medium',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    confidence: 'low',
    description: 'Following redirects can bypass SSRF protections (redirect to internal IP).',
    fix: 'Disable redirect following or re-validate the redirect target URL',
  },
  {
    rule: 'SSRF_PYTHON_REQUESTS',
    title: 'SSRF: Python requests with User Input',
    regex: /requests\.(?:get|post|put|delete|head|patch)\s*\(\s*(?:request\.|flask\.|data|args|form)/g,
    severity: 'critical',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'User-controlled URL in Python requests enables SSRF.',
    fix: 'Validate URL scheme (https only), resolve DNS and check against private IP ranges',
  },
  {
    rule: 'SSRF_IMAGE_PROXY',
    title: 'SSRF: Image/Proxy URL from User Input',
    regex: /(?:imageUrl|image_url|proxyUrl|proxy_url|avatarUrl|avatar_url|iconUrl|icon_url)\s*[:=]\s*(?:req\.|request\.|query|params|body)/gi,
    severity: 'high',
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    description: 'Image/proxy URLs from user input are common SSRF vectors.',
    fix: 'Validate URL, restrict to known CDN domains, or use an image proxy service',
  },
];

// METH-03: comment lines are prose describing the risk, not code — enable
// BaseAgent's opt-in comment lane for every pattern in this table.
for (const p of PATTERNS) p.skipComments = true;

export class SSRFProber extends BaseAgent {
  constructor() {
    super('SSRFProber', 'Detect Server-Side Request Forgery vulnerabilities', 'ssrf');
  }

  async analyze(context) {
    const { files } = context;
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.rb', '.php', '.go'].includes(ext);
    });

    // ENG-01: DataflowAnalyzer-proven-safe sink lines (constant/sanitized
    // URL argument) suppress the corresponding static URL-fetch rules.
    // Literal-target rules (metadata/internal-IP/image-proxy) are NOT
    // suppressible — a hardcoded metadata URL is still flagged by design.
    const SSRF_SUPPRESSIBLE = new Set([
      'SSRF_USER_URL_FETCH', 'SSRF_USER_URL_AXIOS', 'SSRF_URL_TEMPLATE',
      'SSRF_WEBHOOK_URL', 'SSRF_PYTHON_REQUESTS', 'SSRF_REDIRECT_FOLLOW',
    ]);
    const { safeLinesByFile } = DataflowAnalyzer.analyzeFiles(codeFiles);
    let findings = [];
    for (const file of codeFiles) {
      const safeLines = safeLinesByFile.get(file);
      const fileFindings = this.scanFileWithPatterns(file, PATTERNS).filter(f => {
        if (safeLines && SSRF_SUPPRESSIBLE.has(f.rule)
          && (safeLines.has(f.line) || safeLines.has(f.line - 1) || safeLines.has(f.line + 1))) {
          return false;
        }
        return true;
      });
      findings = findings.concat(fileFindings);
    }
    return findings;
  }
}

export default SSRFProber;
