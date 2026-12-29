/**
 * InjectionTester Agent
 * ======================
 *
 * Detects injection vulnerabilities by tracing data flow patterns
 * from user input to dangerous sinks.
 *
 * Covers: SQL Injection, NoSQL Injection, Command Injection,
 *         Code Injection, XSS, LDAP Injection, Template Injection,
 *         Header Injection, Path Traversal, Log Injection,
 *         GraphQL Injection, Open Redirect.
 */

import path from 'path';
import { BaseAgent } from './base-agent.js';
import { DataflowAnalyzer } from '../core/ast/dataflow.js';

// =============================================================================
// INJECTION PATTERNS
// =============================================================================

export const PATTERNS = [
  // ── SQL Injection ──────────────────────────────────────────────────────────
  {
    rule: 'SQL_INJECTION_TEMPLATE_LITERAL',
    title: 'SQL Injection via Template Literal',
    // Each keyword is anchored to the token SQL requires after it. The previous
// `(?:SELECT|INSERT|...|CREATE|REPLACE|MERGE)[^`]*\$\{` matched the bare
// keywords, so English words that merely start with one — created, updated,
// deleted, inserted, replaced — fired a critical on any template literal like
// `` `created file changed since fix: ${file.path}` ``. Anchoring also lets a
// word that IS a keyword stand in for SQL only with its real continuation
// (`MERGE INTO`, `SELECT ... FROM`), not `merge conflict`.
regex: /`(?:SELECT\s+[\w*`,\s]{1,80}?\b(?:FROM|INTO|SET|VALUES|WHERE)\b|INSERT\s+INTO|UPDATE\s+[\w*`,\s]{1,80}?\bSET\b|DELETE\s+FROM|(?:DROP|ALTER)\s+TABLE|TRUNCATE\s+(?:TABLE\b|(?=[A-Za-z_]*\$\{))|CREATE\s+(?:TABLE|INDEX|UNIQUE|OR\s+REPLACE)|REPLACE\s+INTO|MERGE\s+INTO)[^`]*\$\{/gi,
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A05:2025',
    description: 'SQL query with interpolated template variable. Use parameterized queries ($1, ?) or an ORM.',
    fix: 'Use parameterized queries: db.query("SELECT * FROM users WHERE id = $1", [userId])',
  },
  {
    rule: 'SQL_INJECTION_CONCAT',
    title: 'SQL Injection via String Concatenation',
    regex: /["'](?:SELECT|INSERT|UPDATE|DELETE)\s+[^"']{4,}["']\s*\+/gi,
    severity: 'high',
    cwe: 'CWE-89',
    owasp: 'A05:2025',
    description: 'SQL built with string concatenation is vulnerable to injection. Use parameterized queries.',
    fix: 'Replace string concat with parameterized query or ORM method',
  },
  {
    rule: 'SQL_INJECTION_RAW',
    title: 'Raw SQL Query (Prisma/Sequelize/Knex)',
    regex: /(?:\$queryRaw|\.raw|knex\.raw)\s*\(\s*`[^`]*\$\{/gi,
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A05:2025',
    description: 'ORM raw query with interpolated values bypasses parameterization. Use tagged templates or bind parameters.',
    fix: 'Prisma: use $queryRaw`...${Prisma.sql}...`; Sequelize: use bind parameters',
  },

  // ── NoSQL Injection ────────────────────────────────────────────────────────
  {
    rule: 'NOSQL_INJECTION_WHERE',
    title: 'NoSQL Injection via $where',
    regex: /\$where\s*:/g,
    severity: 'high',
    cwe: 'CWE-943',
    owasp: 'A05:2025',
    description: '$where in MongoDB executes JavaScript and is vulnerable to injection. Use standard query operators.',
    fix: 'Replace $where with standard MongoDB operators ($eq, $gt, $regex, etc.)',
  },
  {
    rule: 'NOSQL_INJECTION_DYNAMIC',
    title: 'NoSQL Injection via Dynamic Query',
    regex: /\.find\(\s*(?:req\.|request\.|ctx\.)/g,
    severity: 'high',
    cwe: 'CWE-943',
    owasp: 'A05:2025',
    description: 'Passing request data directly to MongoDB find() enables NoSQL injection. Validate and whitelist query fields.',
    fix: 'Validate input: only allow expected fields, cast types explicitly',
  },

  // ── Command Injection ──────────────────────────────────────────────────────
  {
    rule: 'CMD_INJECTION_EXEC_TEMPLATE',
    title: 'Command Injection via exec() Template',
    regex: /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'Shell command with interpolated values enables command injection. Use execFile() with argument arrays.',
    fix: 'Use execFile(cmd, [arg1, arg2]) instead of exec(`cmd ${arg}`)', // praxis-ignore CMD_INJECTION_EXEC_TEMPLATE — fix-text example, not real injection
  },
  {
    rule: 'CMD_INJECTION_EXEC_CONCAT',
    title: 'Command Injection via exec() Concatenation',
    regex: /\bexec(?:Sync)?\s*\(\s*["'][^"']*["']\s*\+/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'Shell command built with string concatenation enables injection. Use execFile() with arrays.',
    fix: 'Use execFile(cmd, [arg1, arg2]) or spawn(cmd, args) without shell: true',
  },
  {
    rule: 'CMD_INJECTION_SHELL_TRUE',
    title: 'Command Injection via shell: true',
    regex: /\bspawn(?:Sync)?\s*\([^)]*\bshell\s*:\s*true/g,
    severity: 'high',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'shell: true in spawn enables shell expansion and command injection. Pass args as array without shell.',
    fix: 'Remove shell: true and pass arguments as an array',
  },
  {
    rule: 'CMD_INJECTION_PYTHON_OS',
    title: 'Command Injection via os.system/popen',
    regex: /\b(?:os\.system|os\.popen|subprocess\.call|subprocess\.Popen)\s*\([^)]*(?:f['"]|\.format\(|\s*\+\s*)/g,
    languages: ['.py'],
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'Shell command with string formatting enables injection. Use subprocess.run() with args list.',
    fix: 'Use subprocess.run([cmd, arg1, arg2], shell=False)',
  },

  // ── Code Injection ─────────────────────────────────────────────────────────
  {
    rule: 'CODE_INJECTION_EVAL',
    title: 'Code Injection via eval()',
    regex: /(?<![\w.$])eval\s*\(\s*(?:req\.|request\.|ctx\.|params|query|body|input|data|user)/g,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'eval() with user input executes arbitrary code. Never pass user data to eval.',
    fix: 'Use JSON.parse() for data, a sandboxed interpreter, or restructure to avoid eval',
  },
  {
    rule: 'CODE_INJECTION_EVAL_GENERIC',
    title: 'Code Injection: eval() Usage',
    // Bare eval() only — `model.eval()` / `obj.eval()` are method calls, not the builtin.
    regex: /(?<![\w.$])eval\s*\(/g,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    confidence: 'medium',
    description: 'eval() executes arbitrary code. Replace with JSON.parse(), Function, or a safer alternative.',
    fix: 'Replace eval() with JSON.parse() or a domain-specific parser',
  },
  {
    rule: 'CODE_INJECTION_NEW_FUNCTION',
    title: 'Code Injection via new Function()',
    regex: /\bnew\s+Function\s*\(/g,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'new Function() is equivalent to eval(). Avoid dynamic code generation.',
    fix: 'Refactor to avoid dynamic code generation',
  },
  {
    rule: 'CODE_INJECTION_VM',
    title: 'Code Injection via vm.runInNewContext()',
    regex: /\bvm\.(?:runInNewContext|runInThisContext|compileFunction)\s*\(/g,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'Node.js vm module does not provide security isolation. Use vm2 or isolated-vm for untrusted code.',
    fix: 'Use isolated-vm or a proper sandbox for untrusted code execution',
  },

  // ── XSS ────────────────────────────────────────────────────────────────────
  {
    rule: 'XSS_DANGEROUS_HTML',
    title: 'XSS via dangerouslySetInnerHTML',
    regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'dangerouslySetInnerHTML can introduce XSS if the value contains user input.',
    fix: 'Sanitize with DOMPurify: dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(html)}}',
  },
  {
    rule: 'XSS_INNERHTML',
    title: 'XSS via innerHTML Assignment',
    regex: /\.innerHTML\s*=\s*(?!['"]<)/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'innerHTML with dynamic data leads to XSS. Use textContent or DOMPurify.',
    fix: 'Use element.textContent for text, or DOMPurify.sanitize() for HTML',
  },
  {
    rule: 'XSS_DOCUMENT_WRITE',
    title: 'XSS via document.write()',
    regex: /\bdocument\.write(?:ln)?\s*\(/g,
    severity: 'medium',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'document.write() is deprecated and can introduce XSS. Use DOM manipulation.',
    fix: 'Use createElement/appendChild or textContent instead',
  },
  {
    rule: 'XSS_OUTERHTML',
    title: 'XSS via outerHTML Assignment',
    regex: /\.outerHTML\s*=/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'outerHTML with dynamic content enables XSS. Sanitize with DOMPurify.',
    fix: 'Sanitize HTML with DOMPurify before assigning to outerHTML',
  },
  {
    rule: 'XSS_JQUERY_HTML',
    title: 'XSS via jQuery .html()',
    regex: /\$\([^)]+\)\.html\s*\(\s*(?!['"])/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'jQuery .html() with dynamic data enables XSS. Use .text() or sanitize.',
    fix: 'Use .text() for plain text or sanitize HTML with DOMPurify before .html()',
  },
  {
    rule: 'XSS_V_HTML',
    title: 'XSS via Vue v-html Directive',
    regex: /v-html\s*=\s*["']/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'Vue v-html renders raw HTML and is vulnerable to XSS. Sanitize before rendering.',
    fix: 'Sanitize with DOMPurify or use v-text for plain text',
  },

  // ── Path Traversal ─────────────────────────────────────────────────────────
  {
    rule: 'PATH_TRAVERSAL_FS',
    title: 'Path Traversal in File Operations',
    regex: /(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|stat|statSync)\s*\(\s*(?:req\.|request\.|ctx\.|params|query|`[^`]*\$\{)/g,
    severity: 'critical',
    cwe: 'CWE-22',
    owasp: 'A01:2025',
    description: 'User input in file path enables directory traversal (../../etc/passwd). Validate and restrict paths.',
    fix: 'Use path.resolve() + validate that resolved path starts with allowed directory',
  },
  {
    rule: 'PATH_TRAVERSAL_DOTDOT',
    title: 'Path Traversal: No ../ Validation',
    regex: /path\.join\s*\([^)]*(?:req\.|request\.|ctx\.|params|query|body)/g,
    severity: 'high',
    cwe: 'CWE-22',
    owasp: 'A01:2025',
    description: 'path.join() with user input without ../​ validation enables traversal.',
    fix: 'After path.join, verify: if (!resolvedPath.startsWith(allowedDir)) throw new Error()',
  },

  // ── Template Injection ─────────────────────────────────────────────────────
  {
    rule: 'TEMPLATE_INJECTION_EJS',
    title: 'Server-Side Template Injection (EJS)',
    regex: /ejs\.render\s*\(\s*(?:req\.|request\.|ctx\.|body|query|params)/g,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    description: 'Passing user input as an EJS template enables server-side template injection (SSTI).',
    fix: 'Render from template files, pass user data only as template variables',
  },
  {
    rule: 'TEMPLATE_INJECTION_UNESCAPED',
    title: 'Unescaped Template Output',
    regex: /<%[-=]?\s*(?:req\.|request\.|body|query|params)/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    description: 'Unescaped template output with user data enables XSS. Use escaped output.',
    fix: 'Use <%- sanitize(userInput) %> or escape before rendering',
  },

  // ── Header Injection ───────────────────────────────────────────────────────
  {
    rule: 'HEADER_INJECTION',
    title: 'HTTP Header Injection',
    regex: /(?:setHeader|writeHead|header)\s*\([^,]*,\s*(?:req\.|request\.|ctx\.|body|query|params)/g,
    severity: 'high',
    cwe: 'CWE-113',
    owasp: 'A05:2025',
    description: 'User input in HTTP headers enables header injection / response splitting.',
    fix: 'Validate and sanitize: strip newlines (\\r\\n) from header values',
  },

  // ── Open Redirect ──────────────────────────────────────────────────────────
  {
    rule: 'OPEN_REDIRECT',
    title: 'Open Redirect',
    regex: /(?:res\.redirect|redirect|location\.href|window\.location)\s*(?:\(|=)\s*(?:req\.|request\.|ctx\.|query|params)/g,
    severity: 'medium',
    cwe: 'CWE-601',
    owasp: 'A01:2025',
    description: 'Redirecting to user-supplied URL enables phishing via open redirect.',
    fix: 'Validate redirect URL is relative or matches an allowlist of trusted domains',
  },

  // ── Log Injection ──────────────────────────────────────────────────────────
  {
    rule: 'LOG_INJECTION',
    title: 'Log Injection',
    regex: /(?:console\.log|logger\.\w+|log\.\w+)\s*\(\s*`[^`]*\$\{(?:req\.|request\.|ctx\.|body|query|params)/g,
    severity: 'medium',
    cwe: 'CWE-117',
    owasp: 'A09:2025',
    description: 'Unsanitized user input in logs enables log forging and injection attacks.',
    fix: 'Sanitize user input before logging: strip control characters and newlines',
  },

  // ── Regex DoS ──────────────────────────────────────────────────────────────
  {
    rule: 'REDOS',
    title: 'Regular Expression DoS (ReDoS)',
    regex: /new\s+RegExp\s*\(\s*(?:req\.|request\.|ctx\.|body|query|params|input|user)/g,
    severity: 'high',
    cwe: 'CWE-1333',
    owasp: 'A05:2025',
    description: 'User-controlled regex can cause catastrophic backtracking (ReDoS). Validate or use RE2.',
    fix: 'Use the re2 package for user-supplied patterns, or validate regex complexity',
  },
  {
    rule: 'REDOS_NESTED_QUANTIFIER',
    title: 'ReDoS: Nested Quantifiers in Regex',
    // Flags nested quantifiers like (a+)+, (\w+)*, (?:x+)* — but SKIPS
    // fully-anchored patterns (^...$), which backtrack linearly.
    regex: /\/[^/]*\((?:[^()]|\\[()])*[+*][^)]*\)[+*][^$][^/]*\//g,
    severity: 'high',
    cwe: 'CWE-1333',
    owasp: 'A05:2025',
    description: 'Regex with nested quantifiers like (a+)+ or (\\w+)* causes catastrophic backtracking.',
    fix: 'Rewrite to avoid nested repetition or use a non-backtracking engine (re2 package).',
  },
  {
    rule: 'REDOS_DOT_STAR_LOOKAHEAD',
    title: 'ReDoS: .* with Lookahead',
    regex: /\/[^/]*\.\*[^/]*\(\?[!=][^/]*\//g,
    severity: 'medium',
    cwe: 'CWE-1333',
    owasp: 'A05:2025',
    description: 'Regex with .* followed by lookahead can cause catastrophic backtracking on non-matching input.',
    fix: 'Replace .* with a bounded class like [^\\n]{0,N} or use a non-backtracking engine (re2).',
  },

  // ── Command Injection with Secrets ────────────────────────────────────────
  {
    rule: 'CMD_INJECTION_SECRET_INTERPOLATION',
    title: 'Command Injection: Secret in Shell Command',
    regex: /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{[^}]*(?:secret|password|token|apiKey|api_key|credential)[^}]*\}/gi,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'Secret or credential interpolated into shell command. Both a command injection and credential exposure risk.',
    fix: 'Use execFileSync(cmd, [args]) with argument arrays. Never interpolate secrets into shell strings.',
  },

  // ── Python-specific Injection ─────────────────────────────────────────────
  {
    rule: 'PYTHON_SQL_FSTRING',
    title: 'SQL Injection via Python f-string',
    // SQL grammar only — bare DELETE/UPDATE also match English prompts ("Delete {n} cases?").
    regex: /f["'](?:SELECT\s+|INSERT\s+INTO\s+|UPDATE\s+[\w.]+\s+SET\s+|DELETE\s+FROM\s+)(?:[^"'\\]|\\.)*\{/gi,
    languages: ['.py'],
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A05:2025',
    description: 'Python f-string used in SQL query enables SQL injection. Use parameterized queries.',
    fix: 'Use cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
  },
  {
    rule: 'PYTHON_SUBPROCESS_SHELL',
    title: 'Command Injection via subprocess shell=True',
    regex: /subprocess\.(?:run|call|Popen)\s*\([^)]*shell\s*=\s*True/g,
    languages: ['.py'],
    severity: 'high',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    description: 'subprocess with shell=True enables command injection when using user input.',
    fix: 'Use subprocess.run([cmd, arg1, arg2], shell=False)',
  },

  // ── Prototype Pollution ────────────────────────────────────────────────────
  {
    rule: 'PROTOTYPE_POLLUTION',
    title: 'Prototype Pollution',
    regex: /(?:Object\.assign|_\.merge|_\.extend|_\.defaultsDeep|lodash\.merge)\s*\(\s*(?:\{\}|[a-zA-Z]+),\s*(?:req\.|request\.|ctx\.|body|query|params|input|data)/g,
    severity: 'high',
    cwe: 'CWE-1321',
    owasp: 'A05:2025',
    description: 'Merging user input into objects can pollute Object.prototype. Validate input keys.',
    fix: 'Validate keys against an allowlist, or use Object.create(null) as target',
  },

  // ── XXE ────────────────────────────────────────────────────────────────────
  {
    rule: 'XXE_PARSER',
    title: 'XML External Entity (XXE) Injection',
    languages: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    regex: /(?:xml2js|libxmljs|DOMParser|parseXML)\s*(?:\.\w+\s*)?\(/g,
    severity: 'high',
    cwe: 'CWE-611',
    owasp: 'A02:2025',
    confidence: 'medium',
    description: 'XML parsers with default settings may be vulnerable to XXE. Disable external entity processing.',
    fix: 'Disable DTDs and external entities in parser configuration',
  },
  {
    rule: 'XXE_PYTHON_EXTERNAL_ENTITY',
    title: 'Python XXE: External Entities Explicitly Enabled',
    languages: ['.py'],
    regex: /(?:feature_external_ges\s*,\s*True|lxml\.etree\.XMLParser\s*\([^)]*resolve_entities\s*=\s*True|load_dtd\s*=\s*True)/g,
    severity: 'high',
    cwe: 'CWE-611',
    owasp: 'A02:2025',
    description: 'Python XML parser configured to resolve external entities or load DTDs enables XXE attacks.',
    fix: 'Keep feature_external_ges=False / resolve_entities=False or use defusedxml.',
  },

  // ── Insecure Deserialization ────────────────────────────────────────────────
  {
    rule: 'UNSAFE_DESERIALIZE_PICKLE',
    title: 'Unsafe Deserialization: pickle',
    regex: /\bpickle\.loads?\s*\(/g,
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2025',
    description: 'pickle.loads() on untrusted data enables arbitrary code execution.', // praxis-ignore UNSAFE_DESERIALIZE_PICKLE — detector text
    fix: 'Use JSON, msgpack, or protobuf for untrusted data serialization',
  },
  {
    rule: 'UNSAFE_DESERIALIZE_YAML',
    title: 'Unsafe Deserialization: yaml.load()',
    regex: /\byaml\.load\s*\(\s*(?!.*Loader\s*=\s*yaml\.SafeLoader)/g,
    severity: 'high',
    cwe: 'CWE-502',
    owasp: 'A08:2025',
    description: 'yaml.load() without SafeLoader can execute arbitrary Python code.',
    fix: 'Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)',
  },
  {
    rule: 'UNSAFE_DESERIALIZE_UNSERIALIZE',
    title: 'Unsafe Deserialization: PHP unserialize()',
    regex: /\bunserialize\s*\(\s*\$/g,
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2025',
    description: 'PHP unserialize() with user input enables object injection attacks.',
    fix: 'Use json_decode() instead, or validate input with allowed_classes option',
  },

  // ── Vibe Code Detection (AI-generated code with security gaps) ──────────
  // VIBE_TODO_AUTH / VIBE_TODO_VALIDATION live in VibeCodingAgent (canonical
  // owner of the VIBE_* namespace); duplicating them here caused rule-id
  // collisions in the portable registry (v2.0.1 audit).
  {
    rule: 'VIBE_PLACEHOLDER_SECRET',
    title: 'Vibe Code: Placeholder Secret Left in Code',
    regex: /(?:api[_-]?key|secret|password|token)\s*[:=]\s*['"](?:your[_-]?(?:api[_-]?)?key[_-]?here|sk[_-]xxx|changeme|password123|test123|replace[_-]?me|insert[_-]?here|placeholder|example|CHANGE_ME|YOUR_SECRET)['"]/gi,
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'A07:2025',
    description: 'Placeholder secret left in code. AI-generated code often includes example credentials that developers forget to replace.',
    fix: 'Replace with environment variable: process.env.API_KEY. Never commit placeholder secrets.',
  },
  {
    rule: 'VIBE_CRUD_NO_AUTH',
    title: 'Vibe Code: CRUD Endpoints Without Auth Middleware',
    regex: /(?:router|app)\.(?:post|put|patch|delete)\s*\(\s*['"]\/(?:api\/)?(?:users?|posts?|items?|products?|orders?|comments?|messages?)(?:\/:[^'"]*)?['"]\s*,\s*(?:async\s+)?\(\s*(?:req|request)/g,
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'Mutation endpoint (POST/PUT/PATCH/DELETE) with no visible auth middleware. Common in AI-generated CRUD boilerplate.',
    fix: 'Add authentication middleware before the route handler: router.post("/api/users", authMiddleware, handler)',
  },
];

// =============================================================================
// INJECTION TESTER AGENT
// =============================================================================

// ENG-01: expanded beyond the original 3 rules — any static sink rule whose
// line DataflowAnalyzer proved provably constant/sanitized (safeLinesByFile)
// is a false positive at that line (±1 tolerance for multi-line calls).
const STATIC_SUPPRESSIBLE_RULES = new Set([
  'PYTHON_SUBPROCESS_SHELL',
  'CODE_INJECTION_EVAL_GENERIC',
  'UNSAFE_DESERIALIZE_PICKLE',
  'SQL_INJECTION_TEMPLATE_LITERAL',
  'SQL_INJECTION_CONCAT',
  'SQL_INJECTION_RAW',
  'PYTHON_SQL_FSTRING',
  'NOSQL_INJECTION_WHERE',
  'NOSQL_INJECTION_DYNAMIC',
  'CMD_INJECTION_EXEC_TEMPLATE',
  'CMD_INJECTION_EXEC_CONCAT',
  'CMD_INJECTION_SHELL_TRUE',
  'CMD_INJECTION_PYTHON_OS',
  'CMD_INJECTION_SECRET_INTERPOLATION',
  'CODE_INJECTION_EVAL',
  'CODE_INJECTION_NEW_FUNCTION',
  'CODE_INJECTION_VM',
  'XSS_DANGEROUS_HTML',
  'XSS_INNERHTML',
  'XSS_DOCUMENT_WRITE',
  'XSS_OUTERHTML',
  'XSS_JQUERY_HTML',
  'XSS_V_HTML',
  'PATH_TRAVERSAL_FS',
  'PATH_TRAVERSAL_DOTDOT',
  'TEMPLATE_INJECTION_EJS',
  'TEMPLATE_INJECTION_UNESCAPED',
  'UNSAFE_DESERIALIZE_YAML',
  'UNSAFE_DESERIALIZE_UNSERIALIZE',
]);

export class InjectionTester extends BaseAgent {
  constructor() {
    super('InjectionTester', 'Detect injection vulnerabilities across source patterns and dataflow', 'injection');
  }

  async analyze(context) {
    const { files = [] } = context;
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
              '.py', '.rb', '.php', '.go', '.java'].includes(ext);
    });

    const { findings: dataflowFindings, safeLinesByFile } = DataflowAnalyzer.analyzeFiles(codeFiles);
    let findings = [];

    for (const file of codeFiles) {
      const safeLines = safeLinesByFile.get(file);
      const fileFindings = this.scanFileWithPatterns(file, PATTERNS).filter(f => {
        // ±1 line tolerance: dataflow reports the statement's first line,
        // regex rules report the sink call's own line (multi-line calls differ).
        if (safeLines && STATIC_SUPPRESSIBLE_RULES.has(f.rule)
          && (safeLines.has(f.line) || safeLines.has(f.line - 1) || safeLines.has(f.line + 1))) {
          return false;
        }
        return true;
      });
      findings = findings.concat(fileFindings);
    }

    // Merge sink-first dataflow findings, preferring verified dataflow over generic duplicate
    const covered = new Set(findings.map(f => `${f.file}:${f.line}:${f.cwe || ''}`));
    for (const df of dataflowFindings) {
      const key = `${df.file}:${df.line}:${df.cwe || ''}`;
      if (!covered.has(key)) {
        findings.push(df);
        covered.add(key);
      }
    }

    return findings;
  }
}

export default InjectionTester;
