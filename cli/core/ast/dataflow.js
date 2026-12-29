/**
 * Praxis Sink-First Intra-File & Cross-Module Dataflow Analyzer
 * ==============================================================
 *
 * Pure ESM source-to-sink dataflow pass over Python and JavaScript/TypeScript.
 * Tracks HTTP/Web/MCP/file sources AND AI-specific sources (LLM outputs,
 * retrieved RAG chunks, MCP tool results) through local variables, dicts,
 * lists, string formatting, simple constant branches, sanitizers, and
 * cross-module helper functions into dangerous sinks.
 */

import fs from 'fs';
import path from 'path';
import { createFinding, ruleTableLineMask } from '../../agents/base-agent.js';
import { HTTP_SOURCE_RE, AI_LLM_SOURCE_RE, AI_RAG_SOURCE_RE, AI_TOOL_SOURCE_RE, SANITIZER_CALL_RE } from './taint-vocab.js';

const SUPPORTED_EXTS = new Set(['.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);

// Process-local analyzeFiles memo (see analyzeFiles): keyed by
// supported-file path+mtime+size signature, bounded to 8 entries.
const analyzeFilesCache = new Map();

const RANDOM_CALL_RE = /\b(?:random\.(?:random|randint|randrange|choice|choices|uniform|getrandbits)|Math\.random)\s*\(/;
const SECURITY_RANDOM_NAME_RE = /(?:token|secret|session|cookie|csrf|nonce|auth|password|passwd|pwd|reset|key|salt|otp|pin|ticket|hash|rand|map\b|remember)/i;
const ML_FILE_HINT_RE = /(?:train|sft|dpo|eval|dataset|tokenizer|pretrain|distill|benchmark_eval|loss|epoch)/i;

// Suppression syntax matches BaseAgent.isSuppressed (trailing comment on same line)
const SUPPRESS_LINE_RE = /(?:\/\/|#)\s*praxis-ignore(?:\s+([\w,\s-]+))?/;

function isLineSuppressed(line, ruleId) {
  const m = SUPPRESS_LINE_RE.exec(line || '');
  if (!m) return false;
  if (!m[1] || !m[1].trim()) return true;
  const targets = m[1].split(/[,\s]+/).map(s => s.trim()).filter(Boolean);
  return targets.some(t => t === ruleId || t === '*');
}

function getIndent(rawLine) {
  const m = (rawLine || '').match(/^[ \t]*/);
  return m ? m[0].replace(/\t/g, '    ').length : 0;
}

/**
 * Evaluate simple constant numeric/string expressions (used to resolve dead
 * constant branches cleanly without invoking eval).
 */
function evalConstExpr(expr, constMap) {
  if (!expr) return { known: false };
  let s = expr.trim();
  const litM = s.match(/^(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")$/);
  if (litM) return { known: true, val: (litM[1] ?? litM[2]).replace(/\\(.)/g, '$1') };
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return { known: true, val: Number(s) };
  if (s === 'True' || s === 'true') return { known: true, val: true };
  if (s === 'False' || s === 'false') return { known: true, val: false };

  // Replace known numeric/string variables with literals
  const substituted = s.replace(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g, (id) => {
    if (constMap.has(id)) {
      const v = constMap.get(id);
      if (typeof v === 'number' || typeof v === 'boolean') return String(v);
      if (typeof v === 'string') return JSON.stringify(v);
    }
    return id;
  });

  // Safe arithmetic & comparison only (digits, spaces, arithmetic ops, parens)
  if (/^[\d\s+\-*/%().<>!=]+$/.test(substituted)) {
    const cmp = substituted.match(/^(.+?)\s*(<=|>=|==|!=|<|>)\s*(.+)$/);
    const calcArith = (part) => {
      const cleaned = part.replace(/\s+/g, '');
      if (!/^[\d+\-*/().]+$/.test(cleaned)) return null;
      // Compute simple binary/parenthesized arithmetic using tokenizer + shunting-yard
      const toks = cleaned.match(/\d+(?:\.\d+)?|[+\-*/()]/g);
      if (!toks) return null;
      const out = [];
      const ops = [];
      const prec = { '+': 1, '-': 1, '*': 2, '/': 2 };
      const applyOp = () => {
        const op = ops.pop();
        const b = out.pop();
        const a = out.pop();
        if (a === undefined || b === undefined) return false;
        if (op === '+') out.push(a + b);
        else if (op === '-') out.push(a - b);
        else if (op === '*') out.push(a * b);
        else if (op === '/') out.push(b === 0 ? NaN : a / b);
        return true;
      };
      for (const t of toks) {
        if (/^\d/.test(t)) out.push(Number(t));
        else if (t === '(') ops.push(t);
        else if (t === ')') {
          while (ops.length && ops[ops.length - 1] !== '(') if (!applyOp()) return null;
          if (ops.pop() !== '(') return null;
        } else {
          while (ops.length && ops[ops.length - 1] !== '(' && prec[ops[ops.length - 1]] >= prec[t]) {
            if (!applyOp()) return null;
          }
          ops.push(t);
        }
      }
      while (ops.length) if (!applyOp()) return null;
      return out.length === 1 && Number.isFinite(out[0]) ? out[0] : null;
    };
    if (cmp) {
      const l = calcArith(cmp[1]);
      const r = calcArith(cmp[3]);
      if (l !== null && r !== null) {
        const op = cmp[2];
        const res = op === '<' ? l < r : op === '<=' ? l <= r : op === '>' ? l > r : op === '>=' ? l >= r : op === '==' ? l === r : l !== r;
        return { known: true, val: res };
      }
    } else {
      const v = calcArith(substituted);
      if (v !== null) return { known: true, val: v };
    }
  }

  // String literal/known char indexing `guess[N]` or `guess.charAt(N)` and string eq
  const idxMatch = s.match(/^([A-Za-z_]\w*)\[(\d+)\]$/);
  if (idxMatch && typeof constMap.get(idxMatch[1]) === 'string') {
    const ch = constMap.get(idxMatch[1])[Number(idxMatch[2])];
    if (ch !== undefined) return { known: true, val: ch };
  }
  const strEq = s.match(/^(.+?)\s*(==|===|!=|!==)\s*(.+)$/);
  if (strEq) {
    const lv = evalConstExpr(strEq[1], constMap);
    const rv = evalConstExpr(strEq[3], constMap);
    if (lv.known && rv.known) {
      const eq = lv.val === rv.val;
      return { known: true, val: strEq[2].startsWith('!') ? !eq : eq };
    }
  }
  return { known: false };
}

function makeState(opts = {}) {
  return {
    tainted: Boolean(opts.tainted),
    sanitized: Boolean(opts.sanitized),
    sourceKind: opts.sourceKind || null,
    constVal: opts.constVal !== undefined ? opts.constVal : null,
    hasConst: opts.constVal !== undefined && opts.constVal !== null,
  };
}

function mergeStates(a, b) {
  if (!a) return b;
  if (!b) return a;
  return makeState({
    tainted: a.tainted || b.tainted,
    sanitized: a.sanitized && b.sanitized,
    sourceKind: a.sourceKind || b.sourceKind,
  });
}

/**
 * Identifiers referenced by an expression's *code* parts, classified by role:
 * string literal contents are stripped, f-string/template interpolations
 * are kept. `value` reads contribute taint/provenance; `receiver` reads
 * (member-access roots like `param` in `param.encode()`) contribute only
 * when tracked in env (module roots like `base64` do not); `call` targets
 * never contribute value state. `f"echo {bar}"` → [bar]; 
 * `base64.b64decode(tmp).decode()` → [tmp(value)].
 */
function exprValueIdentifiers(s) {
  // Single-pass string scanner: literal contents are dropped, interpolation
  // contents (`${…}`, f-string `{…}`) are kept as code. The previous
  // regex chain stripped '…' spans before "…" spans, so a double-quoted
  // literal containing an apostrophe (`"…'" + q + "'"`) deleted the code
  // between the two apostrophes — including the tainted identifier.
  const src = String(s);
  let code = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const isFString = (c === 'f' || c === 'F') && (src[i + 1] === '"' || src[i + 1] === "'")
      && (i === 0 || !/[A-Za-z0-9_$]/.test(src[i - 1]));
    if (c === '"' || c === "'" || c === '`' || isFString) {
      const quote = isFString ? src[i + 1] : c;
      const isTemplate = isFString || quote === '`';
      i += isFString ? 2 : 1;
      code += quote === '`' ? '``' : `${quote}${quote}`;
      let depth = 0;
      while (i < src.length) {
        const ch = src[i];
        if (ch === '\\') { i += 2; continue; }
        if (isTemplate && depth === 0 && ((quote === '`' && ch === '$' && src[i + 1] === '{') || (isFString && ch === '{'))) {
          i += quote === '`' ? 2 : 1;
          depth = 1;
          code += ' ';
          continue;
        }
        if (isTemplate && depth > 0) {
          if (ch === '{') depth++;
          else if (ch === '}') { depth--; if (depth === 0) { i++; continue; } }
          code += ch;
          i++;
          continue;
        }
        if (ch === quote) { i++; break; }
        i++;
      }
      continue;
    }
    code += c;
    i++;
  }
  const out = [];
  for (const m of code.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const rest = code.slice(m.index + m[1].length);
    if (/^\s*\(/.test(rest)) continue; // call target — value comes from its args
    out.push({ id: m[1], receiver: /^\s*\./.test(rest) });
  }
  return out;
}

function splitCallArgs(argStr) {
  const args = [];
  let depth = 0;
  let quote = null;
  let start = 0;
  for (let i = 0; i < argStr.length; i++) {
    const c = argStr[i];
    if (quote) {
      if (c === '\\') { i++; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '\'' || c === '"' || c === '`') { quote = c; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth = Math.max(0, depth - 1);
    else if (c === ',' && depth === 0) {
      args.push(argStr.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = argStr.slice(start).trim();
  if (tail) args.push(tail);
  return args;
}

const SINK_SPECS = [
  {
    rule: 'DATAFLOW_CMD_INJECTION',
    title: 'Dataflow: Tainted Input Reaches Command Execution',
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    severity: 'critical',
    re: /\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call)|exec|execSync|child_process\.exec(?:Sync)?)\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, line, evalExpr) {
      const args = splitCallArgs(rawArgs);
      if (args.length === 0) return null;
      const first = args[0];
      // Array/list args to subprocess without shell=True are safe unless running `sh -c <tainted>`
      const isSubproc = /\bsubprocess\./.test(line);
      const hasShellTrue = /\bshell\s*=\s*True\b/.test(line);
      const hasShellDashC = /^\[\s*['"](?:\/bin\/)?(?:ba)?sh['"]\s*,\s*['"]-c['"]/.test(first) || /\bcmd\.exe['"]\s*,\s*['"]\/c['"]/i.test(first);
      const listArgState = !hasShellTrue && !hasShellDashC && isSubproc ? evalExpr(first, true) : null;
      if (isSubproc && !hasShellTrue && !hasShellDashC && !listArgState?.shellWrapperTainted) return null;
      if (/\b(?:eval|exec)\s*\(/.test(line) && !/\b(?:os|child_process)\b/.test(line)) return null;
      const st = evalExpr(first);
      if (st.tainted) return st;
      if (listArgState?.shellWrapperTainted) return listArgState;
      // For list cmd (`['sh', '-c', cmd]`) inspect subsequent elements too
      if (hasShellDashC) {
        for (const a of args) {
          const inner = evalExpr(a);
          if (inner.tainted) return inner;
        }
      }
      return null;
    },
    fix: 'Use parameterized argument arrays (`subprocess.run([cmd, arg], shell=False)` / `execFile`) without shell invocation.',
  },
  {
    rule: 'DATAFLOW_PATH_TRAVERSAL',
    title: 'Dataflow: Tainted Input Reaches Filesystem Path',
    cwe: 'CWE-22',
    owasp: 'A01:2025',
    severity: 'critical',
    re: /\b(?:open|send_file|send_from_directory|os\.remove|os\.unlink|fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync)|Path)\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, line, evalExpr, codeAround) {
      if (/\b(?:realpath|abspath)\b[\s\S]{0,120}\bstartswith\b/.test(codeAround)) return null;
      const args = splitCallArgs(rawArgs);
      if (args.length === 0) return null;
      // Check path argument (1st arg, or 2nd for send_from_directory(dir, filename))
      const target = /\bsend_from_directory\b/.test(line) ? (args[1] || args[0]) : args[0];
      const st = evalExpr(target);
      return st.tainted ? st : null;
    },
    fix: 'Canonicalize with `os.path.realpath` / `path.resolve` and verify the resolved path starts with the intended base directory.',
  },
  {
    rule: 'DATAFLOW_SQL_INJECTION',
    title: 'Dataflow: Tainted Input Reaches Unparameterized SQL Query',
    cwe: 'CWE-89',
    owasp: 'A05:2025',
    severity: 'critical',
    re: /\b[\w$]*(?:cursor|cur|conn|con|connection|db|database|pool|sequelize|knex|session|client)\w*\.(?:execute|executemany|query|raw)\s*\(([^;\n]+)\)|\.from_statement\s*\(\s*text\s*\(([^;\n]+)\)|\bsql\.raw\s*\(([^;\n]+)\)|\.run\s*\(\s*sql\.raw\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, _line, evalExpr) {
      const args = splitCallArgs(rawArgs);
      if (args.length >= 2) return null; // parameterized bind tuple/array provided
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Use parameterized queries with bind placeholders (`%s`, `?`, `$1`) instead of string formatting.',
  },
  {
    rule: 'DATAFLOW_CODE_INJECTION',
    title: 'Dataflow: Tainted Input Reaches Code or Template Evaluation',
    cwe: 'CWE-94',
    owasp: 'A05:2025',
    severity: 'critical',
    re: /\b(?:eval|exec|render_template_string|jinja2\.Template|Template|env\.from_string)\s*\(([^;\n]+)\)/,
    // Plain-string-literal validation guard (QUAL-01): sink var must be a
    // quoted literal (startswith/endswith quote checks with early return in
    // the surrounding code) — eval then only ever sees a quoted string, not
    // attacker-controlled code.
    guardSafe(rawArgs, codeAround) {
      const args = splitCallArgs(rawArgs);
      const varM = String(args[0] || '').trim().match(/^([A-Za-z_]\w*)/);
      if (!varM || !codeAround) return false;
      const esc = varM[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const hasStart = new RegExp(`\\b${esc}\\.startswith\\(\\s*['"]`).test(codeAround);
      const hasEnd = new RegExp(`\\b${esc}\\.endswith\\(\\s*['"]`).test(codeAround);
      return hasStart && hasEnd && /\breturn\b/.test(codeAround);
    },
    checkArg(rawArgs, line, evalExpr, codeAround) {
      if (/\b(?:os|re|pattern)\./.test(line)) return null;
      if (this.guardSafe(rawArgs, codeAround)) return null;
      const args = splitCallArgs(rawArgs);
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Avoid `eval()` / `exec()` / `from_string()` on dynamic data; use strict parsers or sandboxed static templates.',
  },
  {
    rule: 'DATAFLOW_XSS',
    title: 'Dataflow: Tainted Input Rendered as Unescaped HTML',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    severity: 'high',
    re: /\b(?:make_response|flask\.make_response|Markup|HTMLResponse|res\.send|response\.write|document\.write(?:ln)?)\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, _line, evalExpr) {
      const args = splitCallArgs(rawArgs);
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Escape dynamic output with context-aware escaping (`html.escape`, `markupsafe.escape`, `DOMPurify.sanitize`).',
  },
  {
    // DOM XSS via property assignment (`el.innerHTML = userInput`) — same rule
    // id as the call-based spec above; the capture group is the RHS expression.
    rule: 'DATAFLOW_XSS',
    title: 'Dataflow: Tainted Input Assigned to innerHTML',
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    severity: 'high',
    re: /\binnerHTML\s*=\s*([^;\n]+)/,
    checkArg(rawArgs, _line, evalExpr) {
      const st = evalExpr((rawArgs || '').trim());
      return st.tainted ? st : null;
    },
    fix: 'Assign via textContent or sanitize with DOMPurify before setting innerHTML.',
  },
  {
    rule: 'DATAFLOW_OPEN_REDIRECT',
    title: 'Dataflow: Tainted Input Controls Redirect Target',
    cwe: 'CWE-601',
    owasp: 'A01:2025',
    severity: 'medium',
    re: /\b(?:flask\.redirect|redirect|res\.redirect|RedirectResponse)\s*\(([^;\n]+)\)|\bHTTPException\s*\(([^;\n]+)\)/,
    // URL allowlist guard (urlparse + netloc/hostname check with early
    // return) before the redirect makes the target provably constrained.
    guardSafe(rawArgs, codeAround, fullCode, sinkLine) {
      if (!rawArgs) return false;
      let text = codeAround || '';
      if (fullCode && sinkLine) {
        const pos = fullCode.indexOf(String(sinkLine).trim().slice(0, 60));
        if (pos > 0) text += '\n' + fullCode.slice(0, pos);
      }
      return /\burlparse\s*\(/.test(text)
        && /\b(?:netloc|hostname)\b/.test(text)
        && /\breturn\b/.test(text);
    },
    checkArg(rawArgs, _line, evalExpr, codeAround, fullCode) {
      if (this.guardSafe(rawArgs, codeAround, fullCode, _line)) return null;
      const raw = rawArgs || '';
      // HTTPException carries the redirect target in a Location header.
      const loc = raw.match(/Location["']?\s*:\s*([^,}\n]+)/);
      if (loc) {
        const st = evalExpr(loc[1]);
        return st.tainted ? st : null;
      }
      const args = splitCallArgs(raw);
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Validate redirect targets against an allowlist of relative paths or trusted hostnames.',
  },
  {
    rule: 'DATAFLOW_LDAP_INJECTION',
    title: 'Dataflow: Tainted Input Reaches LDAP Query Filter',
    cwe: 'CWE-90',
    owasp: 'A05:2025',
    severity: 'high',
    re: /\b(?:search_s|search_ext_s|(?:ldap|conn|connection)\w*\.search(?:_s|_ext_s)?)\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, _line, evalExpr, codeAround, fullCode) {
      if (!/\bldap(?:3)?\b/i.test(fullCode || codeAround)) return null;
      const args = splitCallArgs(rawArgs);
      for (const a of args) {
        const st = evalExpr(a);
        if (st.tainted) return st;
      }
      return null;
    },
    fix: 'Escape untrusted values using `ldap.filter.escape_filter_chars` / `ldap3.utils.conv.escape_filter_chars` before building LDAP filters.',
  },
  {
    rule: 'DATAFLOW_XPATH_INJECTION',
    title: 'Dataflow: Tainted Input Reaches XPath Expression',
    cwe: 'CWE-643',
    owasp: 'A05:2025',
    severity: 'high',
    re: /(?:\betree\.XPath|\.xpath|\.findall|\.find|\.evaluate)\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, line, evalExpr) {
      // Skip JS Array.prototype.find(fn) callbacks
      if (/=>/.test(rawArgs) || /^\s*(?:function\b|\w+\s*=>)/.test(rawArgs)) return null;
      if (/\.(?:find)\s*\(/.test(line) && !/(?:xml|root|tree|doc|elem|xpath)/i.test(line)) return null;
      if (/\.(?:evaluate)\s*\(/.test(line) && !/(?:xpath|xml|doc|elem)/i.test(line)) return null;
      const args = splitCallArgs(rawArgs);
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Parameterize XPath queries with XPath variables (`$var`) or validate input against a strict character allowlist.',
  },
  {
    rule: 'DATAFLOW_SSRF',
    title: 'Dataflow: Tainted Input Controls Outbound HTTP Request URL',
    cwe: 'CWE-918',
    owasp: 'A10:2025',
    severity: 'high',
    re: /\b(?:requests\.(?:get|post|put|delete|head|request)|httpx\.(?:get|post|request)|urllib\.request\.urlopen|fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|https?\.(?:get|post|request)|(?:session|client)\.(?:get|post|request))\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, _line, evalExpr) {
      const args = splitCallArgs(rawArgs);
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Enforce URL scheme/hostname allowlists and block RFC1918/loopback/link-local metadata IPs before outbound fetch.',
  },
  {
    rule: 'DATAFLOW_UNSAFE_DESERIALIZATION',
    title: 'Dataflow: Tainted Input Passed to Pickle/YAML Deserializer',
    cwe: 'CWE-502',
    owasp: 'A08:2025',
    severity: 'critical',
    re: /\b(?:pickle\.loads?|marshal\.loads?|dill\.loads?|yaml\.unsafe_load|yaml\.load|jsYaml\.load|jsYaml\.loadAll|yaml\.loadAll)\s*\(([^;\n]+)\)/,
    checkArg(rawArgs, line, evalExpr) {
      if (/\byaml\.load\b/.test(line) && /\bSafeLoader\b/.test(line)) return null;
      const args = splitCallArgs(rawArgs);
      const st = evalExpr(args[0] || '');
      return st.tainted ? st : null;
    },
    fix: 'Never deserialize untrusted data with `pickle.loads`; use JSON or `yaml.safe_load`.',
  },
  {
    // Weak hash (MD5/SHA1) over security-relevant input — CWE-328. Flags when
    // the hashed value is tainted or the surrounding line names a security
    // artefact (password, token, session, …); plain cache keys are left alone.
    rule: 'DATAFLOW_WEAK_HASH',
    title: 'Dataflow: Weak Hash (MD5/SHA1) Used on Security-Relevant Input',
    cwe: 'CWE-328',
    owasp: 'A02:2025',
    severity: 'high',
    re: /\b(?:hashlib\.(?:md5|sha1)|hashlib\.new\s*\(\s*['"](?:md5|sha1)['"]|createHash\s*\(\s*['"](?:md5|sha1)['"])\s*\(([^;\n]*)\)/,
    checkArg(rawArgs, line, evalExpr) {
      const args = splitCallArgs(rawArgs);
      const st = evalExpr(args[0] || '');
      if (st.tainted) return st;
      if (SECURITY_RANDOM_NAME_RE.test(line)) return { tainted: true, sourceKind: 'http' };
      return null;
    },
    fix: 'Use a strong hash (`hashlib.sha256`, `bcrypt`/`argon2` for passwords) — MD5/SHA1 are broken for security purposes.',
  },
];

export class DataflowAnalyzer {
  /**
   * Build lightweight cross-module function summaries across Python & JS/TS files
   * so helper calls across modules (`helpers.sanitize(x)` vs `helpers.wrap(x)`)
   * preserve or clear taint accurately.
   */
  static buildModuleIndex(files = []) {
    // Scoped keys: `${absoluteModuleStem}:${fnName}` — unambiguous.
    // Bare fnName keys: present only when every defining module agrees on
    // the summary; conflicting definitions get an { ambiguous: true }
    // marker so callers treat them as unknown instead of last-wins.
    const fnSummary = new Map();
    const records = []; // { stem, fnName, bodyText, retExpr, summary } for the fixpoint below

    for (const file of files) {
      const ext = path.extname(file).toLowerCase();
      if (!SUPPORTED_EXTS.has(ext)) continue;
      let content;
      try { content = fs.readFileSync(file, 'utf8'); } catch { continue; }
      if (!content) continue;

      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const pyFn = line.match(/^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:->[^:]*)?:/);
        const jsFn = line.match(/^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/);
        const arrowFn = line.match(/^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>/);
        const m = pyFn || jsFn || arrowFn;
        if (!m) continue;

        const fnName = m[1];
        const paramsRaw = arrowFn && !pyFn && !jsFn ? (arrowFn[2] ?? arrowFn[3] ?? '') : m[2];
        const params = paramsRaw.split(',').map(p => p.trim().split(/[:=]/)[0].trim()).filter(p => p && p !== 'self' && p !== 'cls');
        const indent = getIndent(line);
        const bodyLines = [];
        // Single-line bodies (`function f() { return x; }`) — capture the
        // same-line remainder or one-liner summaries come out empty.
        if (!pyFn && line.includes('{')) {
          const rest = line.slice(line.indexOf('{') + 1).replace(/\}\s*;?\s*$/, '');
          if (rest.trim()) bodyLines.push(rest);
        } else if (arrowFn && line.includes('=>')) {
          // Brace-less arrow expression body (`const f = () => expr;`) —
          // the body is exactly this expression, not the following chunk.
          const expr = line.slice(line.indexOf('=>') + 2).trim();
          if (expr) bodyLines.push(expr.replace(/;\s*$/, ''));
        }
        const capturedExprBody = arrowFn && !line.includes('{') && bodyLines.length > 0;
        for (let j = i + 1; !capturedExprBody && j < Math.min(lines.length, i + 120); j++) {
          const b = lines[j];
          if (pyFn) {
            if (b.trim() && !b.trim().startsWith('#') && getIndent(b) <= indent) break;
          } else if (b.trim() === '}' || b.trim() === '};') {
            break;
          }
          bodyLines.push(b);
        }
        const bodyText = bodyLines.join('\n');
        const sanitizes = SANITIZER_CALL_RE.test(bodyText);
        const returnMatch = bodyText.match(/\breturn\s+([^\n;]+)/);
        const retExpr = returnMatch ? returnMatch[1].trim() : '';
        // Scope source detection to the RETURN expression when one exists:
        // a source mentioned anywhere in a long captured body (or in the
        // following chunk a brace-less arrow accidentally swallows) must
        // not make the function "return source" — e.g. a CLI arg parser
        // returning its opts object, or a homedir path helper.
        const returnsSource = retExpr
          ? (HTTP_SOURCE_RE.test(retExpr) || AI_LLM_SOURCE_RE.test(retExpr) || AI_RAG_SOURCE_RE.test(retExpr))
          : (HTTP_SOURCE_RE.test(bodyText) || AI_LLM_SOURCE_RE.test(bodyText) || AI_RAG_SOURCE_RE.test(bodyText));
        const returnsConst = Boolean(retExpr && (/^['"][^'"]*['"]$/.test(retExpr) || /^\d+$/.test(retExpr)));
        // Param names may carry Python vararg markers (`*args`, `**kwargs`) or
        // other regex metacharacters — strip/escape before building a RegExp.
        const propagates = Boolean(!returnsConst && params.some(p => {
          const safe = String(p).replace(/^\*+/, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          return safe && new RegExp(`\\b${safe}\\b`).test(bodyText);
        }));

        const summary = { returnsSource, sanitizes, returnsConst, propagates };
        const stem = path.resolve(file).replace(/\.(?:py|m?js|cjs|jsx|tsx?)$/i, '').replace(/\\/g, '/');
        fnSummary.set(`${stem}:${fnName}`, summary);
        records.push({ stem, fnName, bodyText, retExpr, summary });
      }
    }

    // Transitive summary fixpoint (FEAT-02): a wrapper that merely calls a
    // source-returning helper becomes source-returning itself (and likewise
    // for sanitizers via its return expression), iterated to a fixed point.
    // Resolution: same-module scoped summary first, else the unique bare
    // summary when every defining module agrees.
    const CALL_NAME_RE = /([A-Za-z_$][\w$]*)\s*\(/g;
    const CONTROL_KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'new', 'typeof', 'await', 'yield', 'else', 'do']);
    const lookupSummary = (fromStem, callee) => {
      const scoped = fnSummary.get(`${fromStem}:${callee}`);
      if (scoped) return scoped;
      let found = null;
      let matches = 0;
      for (const rec of records) {
        if (rec.fnName !== callee) continue;
        matches++;
        found = rec.summary;
      }
      return matches === 1 ? found : null;
    };
    for (let pass = 0; pass < 3; pass++) {
      let changed = false;
      for (const rec of records) {
        const called = new Set([...rec.bodyText.matchAll(CALL_NAME_RE)].map(m => m[1]).filter(n => !CONTROL_KEYWORDS.has(n)));
        const retCalls = new Set([...rec.retExpr.matchAll(CALL_NAME_RE)].map(m => m[1]));
        for (const callee of called) {
          const target = lookupSummary(rec.stem, callee);
          if (!target) continue;
          if (target.returnsSource && !rec.summary.returnsSource) { rec.summary.returnsSource = true; changed = true; }
          if (target.sanitizes && retCalls.has(callee) && !rec.summary.sanitizes) { rec.summary.sanitizes = true; changed = true; }
        }
      }
      if (!changed) break;
    }

    // Bare fnName keys from final summaries: present only when every
    // defining module agrees; conflicts get the ambiguous marker.
    const bareTracker = new Map(); // fnName -> { json, summary, conflict }
    for (const rec of records) {
      const json = JSON.stringify(rec.summary);
      const prev = bareTracker.get(rec.fnName);
      if (!prev) bareTracker.set(rec.fnName, { json, summary: rec.summary, conflict: false });
      else if (prev.json !== json) prev.conflict = true;
    }
    for (const [fnName, entry] of bareTracker) {
      fnSummary.set(fnName, entry.conflict ? { ambiguous: true } : entry.summary);
    }

    return fnSummary;
  }

  /**
   * Analyze a single code file and emit verified source-to-sink dataflow findings
   * plus per-line argument safety metadata (`staticOrSafeLines`).
   */
  static analyzeCode(code, filePath, moduleIndex = new Map()) {
    const ext = path.extname(filePath || '').toLowerCase();
    if (!SUPPORTED_EXTS.has(ext) || !code) {
      return { findings: [], safeCallLines: new Set() };
    }

    const lines = code.split(/\r?\n/);
    const ruleMask = ruleTableLineMask(lines);
    const isMlContext = ML_FILE_HINT_RE.test(filePath || '') || /\bfrom\s+transformers\b|\bimport\s+torch\b/.test(code);

    const findings = [];
    const safeCallLines = new Set();
    const emittedKeys = new Set();

    // ── Import resolution (CORE-11) ────────────────────────────────────────
    // Parse this file's imports so helper calls resolve to the module they
    // were actually imported from (aliases + namespaces), instead of a
    // repo-global bare-name guess.
    const currentDir = path.dirname(path.resolve(filePath));
    const localImports = new Map(); // localName -> { spec, importedName|null, namespace }
    {
      const importLineRes = [
        // JS/TS: import {a, b as c} from 'spec' | import * as ns from 'spec' | import def from 'spec'
        (line) => {
          const m = line.match(/^\s*import\s+(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\{([^}]*)\}|\*\s+as\s+([A-Za-z_$][\w$]*))?\s*from\s*['"]([^'"]+)['"]/);
          if (!m) return;
          const [, def, named, ns, spec] = m;
          if (ns) localImports.set(ns, { spec, importedName: null, namespace: true });
          if (def && !named && !ns) localImports.set(def, { spec, importedName: 'default', namespace: true });
          if (named) {
            for (const part of named.split(',')) {
              const p = part.trim();
              if (!p) continue;
              const asM = p.match(/^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
              if (asM) localImports.set(asM[2] || asM[1], { spec, importedName: asM[1], namespace: false });
            }
          }
        },
        // JS: const ns = require('spec') | const {a, b: c} = require('spec')
        (line) => {
          const m = line.match(/^\s*(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]*)\})\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/);
          if (!m) return;
          const [, def, named, spec] = m;
          if (def) localImports.set(def, { spec, importedName: null, namespace: true });
          if (named) {
            for (const part of named.split(',')) {
              const p = part.trim();
              if (!p) continue;
              const asM = p.match(/^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$/);
              if (asM) localImports.set(asM[2] || asM[1], { spec, importedName: asM[1], namespace: false });
            }
          }
        },
        // Python: from .mod import a, b as c | from mod import *
        (line) => {
          const m = line.match(/^\s*from\s+(\.+[\w.]*|\w[\w.]*)\s+import\s+(.+)$/);
          if (!m) return;
          const [, mod, names] = m;
          for (const part of names.split(',')) {
            const p = part.trim().replace(/[()]/g, '');
            if (!p) continue;
            if (p === '*') { localImports.set('*', { spec: mod, importedName: null, namespace: true }); continue; }
            const asM = p.match(/^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/);
            if (asM) localImports.set(asM[2] || asM[1], { spec: mod, importedName: asM[1], namespace: false });
          }
        },
        // Python: import mod[.sub] [as alias]
        (line) => {
          const m = line.match(/^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?\s*(?:#.*)?$/);
          if (!m) return;
          const local = m[2] || m[1].split('.')[0];
          localImports.set(local, { spec: m[1], importedName: null, namespace: true });
        },
      ];
      for (const line of lines) {
        for (const parse of importLineRes) { try { parse(line); } catch { /* best-effort */ } }
      }
    }

    const stemCache = new Map();
    const resolveModuleStem = (spec) => {
      if (stemCache.has(spec)) return stemCache.get(spec);
      let result = null;
      const candidates = [];
      const pushStem = (p) => {
        const stem = path.resolve(p).replace(/\.(?:py|m?js|cjs|jsx|tsx?)$/i, '').replace(/\\/g, '/');
        candidates.push(stem, stem + '/index');
      };
      if (ext === '.py') {
        const dots = (spec.match(/^\.+/) || [''])[0].length;
        const rest = spec.slice(dots).replace(/\./g, '/');
        let base = currentDir;
        for (let d = 1; d < dots; d++) base = path.dirname(base);
        if (dots > 0) pushStem(path.join(base, rest));
        else pushStem(path.join(currentDir, rest));
      } else if (spec.startsWith('.')) {
        pushStem(path.resolve(currentDir, spec));
      }
      for (const stem of candidates) {
        let found = false;
        for (const key of moduleIndex.keys()) {
          if (key.startsWith(stem + ':')) { found = true; break; }
        }
        if (found) { result = stem; break; }
      }
      stemCache.set(spec, result);
      return result;
    };

    const resolveCallSummary = (callText) => {
      const m = callText.match(/^((?:[A-Za-z_]\w*\.)*)([A-Za-z_]\w*)\s*\(/);
      if (!m) return null;
      const receiver = m[1] ? m[1].replace(/\.$/, '').split('.')[0] : null;
      const fnName = m[2];
      if (receiver && localImports.has(receiver)) {
        const imp = localImports.get(receiver);
        const stem = resolveModuleStem(imp.spec);
        if (stem) return moduleIndex.get(`${stem}:${fnName}`) || null;
        return null; // imported namespace we cannot resolve into the index — never guess
      }
      if (!receiver && localImports.has(fnName)) {
        const imp = localImports.get(fnName);
        if (imp.namespace) return null;
        const stem = resolveModuleStem(imp.spec);
        if (stem) return moduleIndex.get(`${stem}:${imp.importedName || fnName}`) || null;
        return null; // shadowed by an unresolvable import — never fall back to bare
      }
      if (!receiver && localImports.has('*')) {
        const stem = resolveModuleStem(localImports.get('*').spec);
        if (stem) {
          const hit = moduleIndex.get(`${stem}:${fnName}`);
          if (hit) return hit;
        }
      }
      const bare = moduleIndex.get(fnName);
      return bare && !bare.ambiguous ? bare : null;
    };

    // ── MCP tool-handler discovery (FEAT-02) ──────────────────────────────
    // Named handlers registered via the tool-registration APIs and inline
    // arrow handlers are seeded as taint sources at their definition
    // lines below; Python FastMCP @tool decorators seed the next def.
    const toolHandlerNames = new Set();
    const inlineToolParams = new Map(); // lineNo -> [param names]
    {
      const registerRe = /\b(?:server|app)\s*\.\s*tool\s*\(|\bregisterTool\s*\(/g; // praxis-ignore MCP_TOOL_SHELL_EXEC — detector regex
      let m;
      while ((m = registerRe.exec(code)) !== null) {
        const rest = code.slice(m.index + m[0].length);
        const inlineArrow = rest.match(/^\s*[^,()]*,\s*(?:async\s*)?\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>/);
        if (inlineArrow) {
          const lineNo = code.slice(0, m.index).split('\n').length;
          inlineToolParams.set(lineNo, [inlineArrow[1]]);
          continue;
        }
        const namedRef = rest.match(/^\s*[^,()]*,\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*[,)]/);
        if (namedRef && namedRef[1] !== 'async') toolHandlerNames.add(namedRef[1]);
      }
    }
    let pendingPyToolDecorator = false;

    let env = new Map();
    let constMap = new Map();
    let containers = new Map(); // name -> { keys: Map<string, State>, items: State[] }
    let skipDepth = null; // Python indentation depth of an unreachable constant branch
    let skipKind = null; // 'dead-if' (else reachable) | 'dead-else' (else/elif unreachable)
    const elseDeadStack = []; // indents of known-true ifs whose else branch is dead
    const condStack = []; // indents of open Python conditional/loop headers (QUAL-01 join semantics)
    let matchTarget = null;
    let inWebHandler = /\b(?:flask|express|fastapi|app\.route|@app\.|@router\.)\b/i.test(code);

    const evalExpr = (expr) => {
      if (!expr || typeof expr !== 'string') return makeState();
      const s = expr.trim();
      if (!s) return makeState();

      // Literal constant check
      const ce = evalConstExpr(s, constMap);
      if (ce.known) return makeState({ tainted: false, sanitized: true, constVal: ce.val });

      // Constant-folded Python ternary `<a> if <cond> else <b>`: when the
      // condition is a known constant, only the taken branch contributes
      // taint (dead-branch discipline, mirroring the if/else tracking).
      const ternM = s.match(/^(.+)\s+if\s+(.+?)\s+else\s+(.+)$/);
      if (ternM) {
        const cond = evalConstExpr(ternM[2], constMap);
        if (cond.known) return evalExpr(cond.val ? ternM[1] : ternM[3]);
      }

      // Explicit sanitizer call clears taint
      if (SANITIZER_CALL_RE.test(s)) return makeState({ tainted: false, sanitized: true });

      // Cross-module / helper function call `fn(arg)` or `obj.fn(arg)` —
      // resolved through this file's imports when possible (CORE-11). This
      // must run BEFORE the textual source checks below: when the whole
      // expression is one call, a sanitizing/constant summary nets the
      // value safe even though the argument text mentions a source
      // (`wrapClean(req.query.q)`), and a source-returning summary taints
      // even when no source text appears. Unknown summaries fall through.
      const callM = s.match(/^(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\s*\((.*)\)$/);
      if (callM) {
        const summary = resolveCallSummary(s);
        if (summary) {
          if (summary.returnsConst) return makeState({ tainted: false, sanitized: true });
          if (summary.returnsSource) return makeState({ tainted: true, sourceKind: 'http' });
          if (summary.sanitizes) return makeState({ tainted: false, sanitized: true });
          if (summary.propagates) {
            for (const a of splitCallArgs(callM[2])) {
              const st = evalExpr(a);
              if (st.tainted) return st;
            }
            return makeState();
          }
        }
      }

      // Direct source checks
      if (HTTP_SOURCE_RE.test(s)) return makeState({ tainted: true, sourceKind: 'http' });
      if (AI_LLM_SOURCE_RE.test(s)) return makeState({ tainted: true, sourceKind: 'llm' });
      if (AI_RAG_SOURCE_RE.test(s)) return makeState({ tainted: true, sourceKind: 'rag' });
      if (AI_TOOL_SOURCE_RE.test(s)) return makeState({ tainted: true, sourceKind: 'tool' });

      // ConfigParser-style two-arg lookup `conf.get('section', 'key')`
      const configGet = s.match(/^([A-Za-z_]\w*)\.get\s*\(\s*['"][^'"]*['"]\s*,\s*['"]([^'"]+)['"]\s*\)$/);
      if (configGet && containers.has(configGet[1])) {
        const cont = containers.get(configGet[1]);
        if (cont.keys.has(configGet[2])) return cont.keys.get(configGet[2]);
        return makeState();
      }

      // Container key lookup `d['k']` or `d.get('k')` or `lst[N]`
      const dictGet = s.match(/^([A-Za-z_]\w*)(?:\.get\s*\(\s*|\[\s*)['"]([^'"]+)['"]\s*(?:,[^\])]+)?(?:\]|\))$/);
      if (dictGet && containers.has(dictGet[1])) {
        const cont = containers.get(dictGet[1]);
        if (cont.keys.has(dictGet[2])) return cont.keys.get(dictGet[2]);
        return makeState();
      }
      const listIdx = s.match(/^([A-Za-z_]\w*)\[(\d+)\]$/);
      if (listIdx) {
        if (containers.has(listIdx[1])) {
          const cont = containers.get(listIdx[1]);
          const idx = Number(listIdx[2]);
          if (idx < cont.items.length) return cont.items[idx];
        }
        const varSt = env.get(listIdx[1]);
        if (varSt && varSt.tainted) return varSt;
      }
      // List variable passed to subprocess wrapper (`argList = ['sh', '-c', f'echo {bar}']`)
      if (/^[A-Za-z_]\w*$/.test(s) && containers.has(s)) {
        const cont = containers.get(s);
        const hasShellFlag = cont.items.some(it => it.constVal === '-c' || it.constVal === '/c');
        const taintedItem = cont.items.find(it => it.tainted);
        if (taintedItem) {
          return { ...taintedItem, shellWrapperTainted: hasShellFlag };
        }
      }

      // Inspect referenced identifiers inside expression / f-string / concat / format.
      // Known-safe composition (QUAL-01): when every referenced identifier has
      // positive safe provenance in env (constant or sanitized) and none is
      // tainted, the expression is provably untainted — return sanitized
      // instead of the unknown default so safe-line marking can suppress
      // coarse regex rules on it. Merely-present-but-opaque env entries
      // (e.g. a list variable whose items we did not track, or an object
      // built by an untracked factory call) keep the unknown verdict.
      const ids = exprValueIdentifiers(s);
      let agg = null;
      let allPositivelySafe = ids.length > 0;
      for (const { id, receiver } of ids) {
        const st = env.get(id);
        if (!st) {
          // Untracked member roots are module namespaces (base64, helpers, …)
          // and carry no value state; untracked plain values block safe.
          if (!receiver) allPositivelySafe = false;
          continue;
        }
        if (st.tainted) agg = mergeStates(agg, st);
        if (!(st.hasConst || st.sanitized) || st.tainted) allPositivelySafe = false;
      }
      if (agg) return agg;
      if (allPositivelySafe) return makeState({ sanitized: true });
      return makeState();
    };

    const pushFinding = (spec, lineNo, matched, sourceKind) => {
      if (ruleMask && ruleMask.has(lineNo - 1)) return;
      if (isLineSuppressed(lines[lineNo - 1], spec.rule)) return;

      const isAiFlow = sourceKind === 'llm' || sourceKind === 'rag' || sourceKind === 'tool';
      let rule = spec.rule;
      let title = spec.title;
      let category = 'injection';
      let owasp = spec.owasp;

      if (sourceKind === 'llm') {
        rule = 'DATAFLOW_LLM_OUTPUT_TO_SINK';
        title = `Dataflow (LLM05): Unvalidated LLM Output Reaches ${spec.cwe} Sink`;
        category = 'llm';
        owasp = 'ASI05';
      } else if (sourceKind === 'rag') {
        rule = 'DATAFLOW_RAG_CHUNK_TO_SINK';
        title = `Dataflow (LLM08): Untrusted RAG Chunk Flows to ${spec.cwe} Sink`;
        category = 'llm';
        owasp = 'ASI06';
      } else if (isAiFlow) {
        category = 'llm';
        owasp = 'ASI05';
      }

      const key = `${lineNo}:${rule}`;
      if (emittedKeys.has(key)) return;
      emittedKeys.add(key);

      findings.push(createFinding({
        file: filePath,
        line: lineNo,
        column: 1,
        severity: spec.severity,
        category,
        rule,
        title,
        description: `Taint analysis traced untrusted ${sourceKind || 'user'} data through variable assignments into ${spec.cwe} sink.`,
        matched: String(matched).slice(0, 120),
        confidence: 'high',
        evidenceTier: 'proven',
        verified: true,
        verifierNote: `Confirmed ${sourceKind || 'user'} dataflow to sink via intra/cross-module analysis`,
        cwe: spec.cwe,
        owasp,
        fix: spec.fix,
      }));
    };

    for (let i = 0; i < lines.length; i++) {
      let raw = lines[i];
      let trimmed = raw.trim();
      const lineNo = i + 1;
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
      if (ruleMask && ruleMask.has(i)) continue;

      const indent = getIndent(raw);

      // Join bounded multiline parenthesized assignments: `lhs = (` or `lhs += (`
      if (/^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*\s*(?:\+=|=)\s*\($/.test(trimmed)) {
        const joined = [trimmed];
        let depth = 1;
        let k = i + 1;
        let masked = false;
        while (k < lines.length && k < i + 15 && depth > 0) {
          if (ruleMask && ruleMask.has(k)) masked = true;
          const nextTrim = lines[k].trim();
          joined.push(nextTrim);
          for (const ch of nextTrim) {
            if (ch === '(') depth++;
            else if (ch === ')') depth--;
          }
          k++;
        }
        if (masked) {
          i = k - 1;
          continue;
        }
        if (depth === 0) {
          trimmed = joined.join(' ');
          raw = `${' '.repeat(indent)}${trimmed}`;
          i = k - 1;
        }
      }

      // Reset function-local scope at new function definitions (ENG-01):
      // top-level AND nested Python `def`s, JS `function` declarations, and
      // JS arrow-function declarations — otherwise taint from an enclosing
      // scope bleeds into an unrelated inner function that reuses a name.
      const isScopeReset = ext === '.py'
        ? /^(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(/.test(trimmed)
        : (/^(?:export\s+)?(?:async\s+)?function\s+[A-Za-z_$][\w$]*\s*\(/.test(trimmed)
          || /^(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/.test(trimmed));
      if (isScopeReset) {
        env = new Map();
        constMap = new Map();
        containers = new Map();
        skipDepth = null;
        skipKind = null;
        elseDeadStack.length = 0;
        condStack.length = 0;
      }

      // Seed MCP tool-handler params as tool-source taint (FEAT-02): tool
      // arguments are untrusted input by definition, so flows from handler
      // params into sinks (eval/exec/shell/prompts) are traceable findings.
      {
        const fnDefM = trimmed.match(/^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/)
          || trimmed.match(/^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/)
          || trimmed.match(/^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/);
        const isPyDecoratorTarget = Boolean(pendingPyToolDecorator && fnDefM);
        if (isPyDecoratorTarget) pendingPyToolDecorator = false;
        if (fnDefM && (toolHandlerNames.has(fnDefM[1]) || isPyDecoratorTarget)) {
          const params = fnDefM[2].split(',').map(p => p.trim().replace(/^\*+/, '').split(/[:=]/)[0].trim()).filter(p => p && p !== 'self' && p !== 'cls');
          if (params[0]) env.set(params[0], makeState({ tainted: true, sourceKind: 'tool' }));
        }
        // Seed FastAPI-style dependency params as HTTP-source taint:
        // `field: str = Form('')`, `q: str = Query(...)` etc. are declared
        // user input by construction, like req.query in JS handlers.
        if (fnDefM && ext === '.py') {
          for (const seg of fnDefM[2].split(',')) {
            if (!/\b(?:Form|Query|Path|Header|Body|Cookie|File|UploadFile)\s*\(/.test(seg)) continue;
            const pname = seg.trim().replace(/^\*+/, '').split(/[:=]/)[0].trim();
            if (pname && pname !== 'self' && pname !== 'cls') env.set(pname, makeState({ tainted: true, sourceKind: 'http' }));
          }
        }
        if (/^\s*@(?:\w+\.)*(?:mcp\.)?tool\b/.test(raw)) pendingPyToolDecorator = true;
        const inlineParams = inlineToolParams.get(lineNo);
        if (inlineParams) for (const p of inlineParams) env.set(p, makeState({ tainted: true, sourceKind: 'tool' }));
      }

      // Exit unreachable Python dead-constant branch when dedenting
      if (skipDepth !== null) {
        if (indent <= skipDepth && /^(?:elif\b|else\s*:)/.test(trimmed)) {
          if (skipKind === 'dead-else') continue; // elif/else chain is also dead; keep skipping
          skipDepth = null; // enter reachable else branch
          skipKind = null;
          continue;
        }
        if (indent <= skipDepth) {
          skipDepth = null;
          skipKind = null;
        } else {
          continue;
        }
      }

      // Enter the dead else/elif block of a known-true constant if
      if (/^(?:elif\b|else\s*:)/.test(trimmed)) {
        const deadIdx = elseDeadStack.lastIndexOf(indent);
        if (deadIdx >= 0) {
          elseDeadStack.splice(deadIdx, 1);
          skipDepth = indent;
          skipKind = 'dead-else';
          continue;
        }
      }

      // Conditional-block tracking (QUAL-01 soundness): assignments under a
      // Python conditional/loop header may not execute, so they join (merge)
      // into env instead of overwriting — a conditional `x = ""` must not
      // clobber taint from an unconditional `x = request...` assignment.
      while (condStack.length && indent <= condStack[condStack.length - 1]) condStack.pop();
      if (ext === '.py' && /^(?:if|elif|else|for|while|with|try|except|match|case)\b[^;]*:\s*$/.test(trimmed)) {
        condStack.push(indent);
      }
      const inConditional = ext === '.py' && condStack.length > 0 && indent > condStack[condStack.length - 1];
      const setJoined = (name, st) => {
        const prev = env.get(name);
        if (!inConditional || !prev) {
          env.set(name, st);
          if (st.hasConst) constMap.set(name, st.constVal); else constMap.delete(name);
          return;
        }
        if (prev.hasConst && st.hasConst && prev.constVal === st.constVal) { env.set(name, st); return; }
        env.set(name, mergeStates(prev, st));
        constMap.delete(name);
      };

      // Simple dead constant branch tracking (`if (7 * 42) - num > 200:` and `match guess: case 'A':`)
      const pyIf = trimmed.match(/^if\s+(.+?)\s*:$/);
      if (pyIf) {
        const cond = evalConstExpr(pyIf[1], constMap);
        if (cond.known && cond.val === false) {
          skipDepth = indent;
          skipKind = 'dead-if';
          continue;
        }
        if (cond.known && cond.val === true) {
          elseDeadStack.push(indent);
        }
      }
      const pyMatch = trimmed.match(/^match\s+([A-Za-z_]\w*)\s*:$/);
      if (pyMatch && constMap.has(pyMatch[1])) {
        matchTarget = { indent, val: constMap.get(pyMatch[1]) };
        continue;
      }
      if (matchTarget) {
        if (indent <= matchTarget.indent && !trimmed.startsWith('case ')) {
          matchTarget = null;
        } else {
          const pyCase = trimmed.match(/^case\s+(.+?)\s*:$/);
          if (pyCase) {
            const caseExpr = pyCase[1].trim();
            if (caseExpr !== '_') {
              const alts = caseExpr.split('|').map(a => evalConstExpr(a.trim(), constMap));
              const matchesAny = alts.some(a => a.known && a.val === matchTarget.val);
              if (!matchesAny) {
                skipDepth = indent;
                continue;
              }
            }
          }
        }
      }

      // Trust boundary sink: session[k] = tainted / session.user = tainted /
      // app.locals.x = tainted (ENG-02/BenchProctor JS form)
      const sessMatch = raw.match(/\b(?:flask\.)?(?:session|req\.session)\s*\[\s*['"][^'"]+['"]\s*\]\s*=\s*(.+)$/)
        || raw.match(/\b(?:[\w$]+\.)?(?:session|locals)\.[\w$]+\s*=\s*(.+)$/);
      if (sessMatch) {
        const rhsState = evalExpr(sessMatch[1]);
        if (rhsState.tainted) {
          pushFinding({
            rule: 'DATAFLOW_TRUST_BOUNDARY',
            title: 'Dataflow: Tainted Input Stored in Session Trust Boundary',
            cwe: 'CWE-501',
            owasp: 'A01:2025',
            severity: 'high',
            fix: 'Validate/sanitize untrusted values and verify authz before persisting them into session state.',
          }, lineNo, trimmed, rhsState.sourceKind);
        }
      }

      // ConfigParser-style store `conf.set('section', 'key', expr)` — tracked
      // in the same container-key space as dict assignments so a later
      // `conf.get('section', 'key')` resolves to the stored value's state.
      const configSet = trimmed.match(/^([A-Za-z_]\w*)\.set\(\s*['"][^'"]*['"]\s*,\s*['"]([^'"]+)['"]\s*,\s*(.+)\);?$/);
      if (configSet) {
        const [, cName, cKey, cValue] = configSet;
        if (!containers.has(cName)) containers.set(cName, { keys: new Map(), items: [] });
        const cPrev = containers.get(cName).keys.get(cKey);
        const cState = evalExpr(cValue);
        containers.get(cName).keys.set(cKey, inConditional && cPrev ? mergeStates(cPrev, cState) : cState);
      }

      // Dict key assignment `d['k'] = expr`
      const dictAssign = trimmed.match(/^([A-Za-z_]\w*)\[\s*['"]([^'"]+)['"]\s*\]\s*=\s*(.+)$/);
      if (dictAssign) {
        const [, dName, kName, rhs] = dictAssign;
        if (!containers.has(dName)) containers.set(dName, { keys: new Map(), items: [] });
        const dPrev = containers.get(dName).keys.get(kName);
        const dState = evalExpr(rhs);
        containers.get(dName).keys.set(kName, inConditional && dPrev ? mergeStates(dPrev, dState) : dState);
      }

      // List append `lst.append(expr)` / `lst.push(expr)`
      const listAppend = trimmed.match(/^([A-Za-z_]\w*)\.(?:append|push)\s*\((.+)\);?$/);
      if (listAppend) {
        const [, lName, rhs] = listAppend;
        if (!containers.has(lName)) containers.set(lName, { keys: new Map(), items: [] });
        containers.get(lName).items.push(evalExpr(rhs));
      }

      // Bare list pop/shift statement `lst.pop(0);` — mutates the tracked
      // container exactly like the assignment form (later index reads must
      // see the post-pop contents, e.g. pop(0) then lst[1] is the former
      // third element, not the tainted second one).
      const barePop = trimmed.match(/^([A-Za-z_]\w*)\.(pop|shift)\s*\((\d*)\s*\)\s*;?$/);
      if (barePop && containers.has(barePop[1])) {
        const items = containers.get(barePop[1]).items;
        const idx = barePop[3] !== '' && ext === '.py' ? Number(barePop[3]) : (barePop[2] === 'shift' ? 0 : Math.max(0, items.length - 1));
        if (items.length > 0) items.splice(Math.min(idx, items.length - 1), 1);
      }

      // List pop `lst.pop(idx)` / `lst.shift()`
      const listPop = trimmed.match(/^(?:(?:const|let|var)\s+)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\.(?:pop|shift)\s*\((\d*)\)/);
      if (listPop && containers.has(listPop[2])) {
        const items = containers.get(listPop[2]).items;
        const idx = listPop[3] ? Number(listPop[3]) : 0;
        const popped = items.splice(idx, 1)[0] || makeState();
        setJoined(listPop[1], popped);
      }

      // Accumulative string append (`RESPONSE += expr` -> Flask route HTML XSS)
      const appendAssign = trimmed.match(/^([A-Za-z_]\w*)\s*\+=\s*(.+?);?$/);
      if (appendAssign) {
        const [, lhs, rhs] = appendAssign;
        const merged = mergeStates(env.get(lhs), evalExpr(rhs));
        env.set(lhs, merged);
        constMap.delete(lhs);
      }

      // Flask route returning tainted unescaped string (`return RESPONSE`)
      const retM = trimmed.match(/^return\s+([A-Za-z_]\w*)\s*$/);
      if (retM && inWebHandler && /\b(?:flask|make_response)\b/.test(code)) {
        const retSt = env.get(retM[1]);
        if (retSt && retSt.tainted && !/\b(?:jsonify)\b/.test(raw)) {
          pushFinding({
            rule: 'DATAFLOW_XSS',
            title: 'Dataflow: Tainted Input Returned Unescaped From Web Route',
            cwe: 'CWE-79',
            owasp: 'A05:2025',
            severity: 'high',
            fix: 'Escape untrusted values with `html.escape` / `markupsafe.escape` or render via escaped templates (`render_template`).',
          }, lineNo, trimmed, retSt.sourceKind);
        }
      }

      // Destructuring assignment `const {url, id: myId} = rhs` / `const [a, b] = rhs`
      // — each local inherits the RHS taint (or the tracked container slot).
      const objDestructureM = trimmed.match(/^(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.+?);?$/);
      const arrDestructureM = !objDestructureM && trimmed.match(/^(?:const|let|var)\s*\[([^\]]*)\]\s*=\s*(.+?);?$/);
      const destructureM = objDestructureM || arrDestructureM;
      const assignM = trimmed.match(/^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^=].*?);?$/);
      if (destructureM) {
        const [, namesRaw, rhsRaw] = destructureM;
        const rhsText = rhsRaw.trim();
        const rhsState = evalExpr(rhsText);
        const rhsIdent = rhsText.match(/^([A-Za-z_$][\w$]*)$/)?.[1];
        const cont = rhsIdent && containers.has(rhsIdent) ? containers.get(rhsIdent) : null;
        namesRaw.split(',').map(s => s.trim()).filter(Boolean).forEach((entry, idx) => {
          let local;
          let slotState = rhsState;
          if (objDestructureM) {
            const partM = entry.match(/^(?:([A-Za-z_$][\w$]*)|'([^']+)'|"([^"]+)")(?:\s*:\s*([A-Za-z_$][\w$]*))?(?:\s*=.*)?$/);
            if (!partM) return;
            const prop = partM[1] || partM[2] || partM[3];
            local = partM[4] || prop;
            if (cont && cont.keys.has(prop)) slotState = cont.keys.get(prop);
          } else {
            const partM = entry.match(/^([A-Za-z_$][\w$]*)(?:\s*=.*)?$/);
            if (!partM) return;
            local = partM[1];
            if (cont && cont.items[idx]) slotState = cont.items[idx];
          }
          if (!local) return;
          setJoined(local, slotState);
        });
      }

      // General assignment `lhs = rhs` (preserve multiline `lhs = (\n ...\n)` RHS on next lines too)
      else if (assignM && !trimmed.startsWith('if ') && !trimmed.startsWith('elif ') && !trimmed.startsWith('return ')) {
        const [, lhs, rhs] = assignM;
        const st = evalExpr(rhs);
        setJoined(lhs, st);

        // Weak PRNG assigned to security/cookie/token variable (or in non-ML web handler)
        if (!isMlContext && RANDOM_CALL_RE.test(rhs) && (SECURITY_RANDOM_NAME_RE.test(lhs) || inWebHandler)) {
          pushFinding({
            rule: 'DATAFLOW_WEAK_PRNG',
            title: 'Weak Predictable Randomness in Security/Web Context',
            cwe: 'CWE-330',
            owasp: 'A02:2025',
            severity: 'high',
            fix: 'Use `secrets` (`secrets.token_urlsafe`, `secrets.SystemRandom`) in Python or `crypto.randomBytes`/`crypto.randomUUID` in Node.js.',
          }, lineNo, trimmed, 'prng');
        }
      }

      // Weak PRNG returned directly from a web handler (`return random.random()`)
      if (!isMlContext && inWebHandler && /^return\b/.test(trimmed) && RANDOM_CALL_RE.test(trimmed) && !/\b(?:secrets\.|SystemRandom|randomBytes|randomUUID)\b/.test(trimmed)) {
        pushFinding({
          rule: 'DATAFLOW_WEAK_PRNG',
          title: 'Weak Predictable Randomness Returned From Web Handler',
          cwe: 'CWE-330',
          owasp: 'A02:2025',
          severity: 'high',
          fix: 'Use `secrets` (`secrets.token_urlsafe`, `secrets.SystemRandom`) in Python or `crypto.randomBytes`/`crypto.randomUUID` in Node.js.',
        }, lineNo, trimmed, 'prng');
      }

      // AI prompt sink: untrusted RAG chunk or user input interpolated into system/messages/PromptTemplate
      if (/\b(?:messages|system_prompt|systemPrompt|PromptTemplate|chat\.completions\.create|messages\.create|llm\.invoke)\b/.test(raw)) {
        const promptVars = raw.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g) || [];
        for (const pv of promptVars) {
          const st = env.get(pv);
          if (st && st.tainted && (st.sourceKind === 'rag' || st.sourceKind === 'http' || st.sourceKind === 'tool')) {
            pushFinding({
              rule: 'DATAFLOW_UNTRUSTED_TO_PROMPT',
              title: `Dataflow (LLM01): Untrusted ${st.sourceKind.toUpperCase()} Data Flows Into LLM Prompt`,
              cwe: 'CWE-74',
              owasp: 'ASI01',
              severity: 'high',
              fix: 'Delimit and quarantine untrusted input/RAG chunks from system instructions; run prompt-injection & schema guards.',
            }, lineNo, trimmed, st.sourceKind);
            break;
          }
        }
      }

      // Sink checks
      // ENG-01: bounded multi-line sink-call joining — a sink call whose
      // parentheses stay unclosed at EOL (max 10 lines, mirroring the
      // multi-line assignment joining above) is matched as one logical
      // line so `cursor.execute(\n  q + user\n)` traces like its
      // single-line form. Continuation lines are consumed, not re-scanned.
      let sinkRaw = raw;
      {
        const opens = (raw.match(/\(/g) || []).length;
        const closes = (raw.match(/\)/g) || []).length;
        // Only join when this line actually opens a sink-shaped call —
        // otherwise any unclosed registration/def line would swallow the
        // following lines and misattribute their findings to itself.
        const SINK_HINT_RE = /\b(?:execute|executemany|query|raw|eval|exec|execSync|spawn|spawnSync|execFile|system|popen|subprocess|send|write|fetch|axios|redirect|evaluate|findall|from_statement|sql|HTMLResponse|RedirectResponse|HTTPException|loads|load|from_string|Template)\s*\(/;
        if (opens > closes && SINK_HINT_RE.test(raw)) {
          const joined = [raw.trim()];
          let depth = opens - closes;
          let k = i + 1;
          while (k < lines.length && k < i + 10 && depth > 0) {
            const nt = lines[k].trim();
            joined.push(nt);
            depth += (nt.match(/\(/g) || []).length - (nt.match(/\)/g) || []).length;
            k++;
          }
          if (depth === 0) {
            sinkRaw = joined.join(' ');
            i = k - 1;
          }
        }
      }
      const codeAround = lines.slice(Math.max(0, i - 10), Math.min(lines.length, i + 3)).join('\n');
      for (const spec of SINK_SPECS) {
        const sm = sinkRaw.match(spec.re);
        if (!sm) continue;
        const captured = sm.slice(1).find(g => g !== undefined) ?? '';
        const hitState = spec.checkArg(captured, sinkRaw, evalExpr, codeAround, code);
        if (hitState) {
          pushFinding(spec, lineNo, sm[0], hitState.sourceKind);
        } else {
          // Track provably constant/sanitized sink lines so coarse regex rules don't FP on them
          const firstArg = splitCallArgs(captured)[0] || '';
          const argState = evalExpr(firstArg);
          if (argState.hasConst || argState.sanitized || spec.guardSafe?.(captured, codeAround, code, sinkRaw)) {
            safeCallLines.add(lineNo);
          }
        }
      }
    }

    return { findings, safeCallLines };
  }

  static analyzeFiles(files = []) {
    // ENG-01 perf: InjectionTester, SSRFProber, and LLMIntegrationScanner
    // each need this pass; memoize per supported-file signature
    // (path+mtime+size) so a scan pays the dataflow cost once, not 3x.
    // Long-lived processes (web UI) stay correct because any file change
    // alters the signature.
    const cacheKey = [...new Set(files.filter(f => SUPPORTED_EXTS.has(path.extname(f).toLowerCase())))]
      .sort()
      .map(f => { try { const st = fs.statSync(f); return `${f}:${st.mtimeMs}:${st.size}`; } catch { return `${f}:?`; } })
      .join('\n');
    const cached = analyzeFilesCache.get(cacheKey);
    if (cached) return cached;

    const moduleIndex = DataflowAnalyzer.buildModuleIndex(files);
    const allFindings = [];
    const safeLinesByFile = new Map();

    for (const file of files) {
      const ext = path.extname(file).toLowerCase();
      if (!SUPPORTED_EXTS.has(ext)) continue;
      let content;
      try { content = fs.readFileSync(file, 'utf8'); } catch { continue; }
      const { findings, safeCallLines } = DataflowAnalyzer.analyzeCode(content, file, moduleIndex);
      allFindings.push(...findings);
      if (safeCallLines.size > 0) safeLinesByFile.set(file, safeCallLines);
    }

    const result = { findings: allFindings, safeLinesByFile };
    analyzeFilesCache.set(cacheKey, result);
    while (analyzeFilesCache.size > 8) analyzeFilesCache.delete(analyzeFilesCache.keys().next().value);
    return result;
  }
}

export default DataflowAnalyzer;
