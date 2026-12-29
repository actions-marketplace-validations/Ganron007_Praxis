import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ASTParser, NodeType, TokenType } from '../core/ast/parser.js';
import { ScopeTree, ScopeType } from '../core/ast/scope-tree.js';
import { TaintTracker } from '../core/ast/taint-tracker.js';
import { GuardrailDetector } from '../core/ast/guardrail-detector.js';
import { DataflowAnalyzer } from '../core/ast/dataflow.js';
import { matchesGhsaRange } from '../agents/supply-chain-agent.js';
import { VerifierAgent } from '../agents/verifier-agent.js';

describe('Praxis AST & CST Parser', () => {
  it('tokenizes JavaScript code correctly', () => {
    const code = 'const apiKey = "sk-12345";\nfunction query(id) { return id; }';
    const { tokens, lines } = ASTParser.parse(code, 'app.js');
    assert.ok(tokens.length > 0);
    assert.equal(lines.length, 2);
    const keywords = tokens.filter(t => t.type === TokenType.KEYWORD);
    assert.ok(keywords.some(k => k.value === 'const'));
    assert.ok(keywords.some(k => k.value === 'function'));
  });

  it('parses Python functions, classes, and variables', () => {
    const pyCode = 'class Database:\n    def execute(self, query):\n        val = 42\n        return val';
    const { ast, lang } = ASTParser.parse(pyCode, 'db.py');
    assert.equal(lang, 'python');
    assert.equal(ast.type, NodeType.PROGRAM);
    assert.ok(ast.body.length > 0);
  });

  it('handles template literals and function calls in JavaScript', () => {
    const code = 'const sql = `SELECT * FROM users WHERE id = ${userId}`;\nexec(sql);';
    const { ast } = ASTParser.parse(code, 'server.js');
    assert.ok(ast.body.some(node => node.type === NodeType.VARIABLE_DECLARATION));
    assert.ok(ast.body.some(node => node.type === NodeType.CALL_EXPRESSION && node.callee === 'exec'));
  });

  it('is fault-tolerant and does not throw on syntax errors', () => {
    const brokenCode = 'function broken( { const x = ;';
    assert.doesNotThrow(() => {
      const { ast } = ASTParser.parse(brokenCode, 'broken.js');
      assert.ok(ast);
    });
  });
});

describe('Svelte Acorn TypeScript parser regressions', () => {
  it('accepts const type parameters, decorators, assertions, and enum bindings', () => {
    const cases = [
      ['const-generic.ts', 'function f<const T>(x: T): T { return x; }'],
      ['decorators.ts', '@sealed class C { @dec method(x: number): string { return String(x); } }'],
      ['assertions.ts', 'const a = (x as string); const b = <string>x;'],
      ['enum.ts', 'enum E { A, B }\nconst e: E = E.A;'],
    ];
    for (const [file, code] of cases) {
      assert.equal(ASTParser.validateSyntax(code, file), true, file);
      const { ast } = ASTParser.parse(code, file);
      assert.equal(ast.type, NodeType.PROGRAM, file);
      assert.ok(ast.body.length > 0, file);
    }
  });

  it('restores parser state after a syntax error', () => {
    assert.equal(ASTParser.validateSyntax('function broken( { const x = ;', 'broken.ts'), false);
    assert.equal(ASTParser.validateSyntax('function f<const T>(x: T): T { return x; }', 'good.ts'), true);
  });
});

describe('Praxis ScopeTree & Symbol Resolver', () => {
  it('constructs lexical scopes and resolves parameters', () => {
    const code = `
function handler(req, res) {
  const userId = req.params.id;
  function internal() {
    const secret = "static_key";
  }
}
`;
    const { ast } = ASTParser.parse(code, 'handler.js');
    const tree = ScopeTree.build(ast, code);

    const fnScope = tree.getEnclosingFunction(3);
    assert.ok(fnScope);
    assert.equal(fnScope.name, 'handler');
    assert.ok(fnScope.variables.has('req'));
    assert.ok(fnScope.variables.has('res'));
    assert.ok(fnScope.variables.get('req').isParam);
  });

  it('detects static vs dynamic variables in scope', () => {
    const code = `
const API_KEY = "sk-fixed-constant-123";
let dynamicVar = "initial";
dynamicVar = process.env.TOKEN;
`;
    const { ast } = ASTParser.parse(code, 'config.js');
    const tree = ScopeTree.build(ast, code);

    assert.equal(tree.isVariableStatic('API_KEY', 2), true);
    assert.equal(tree.isVariableStatic('dynamicVar', 4), false);
  });

  it('detects try/catch blocks', () => {
    const code = `
try {
  dangerousOp();
} catch (err) {
  handleError(err);
}
`;
    const { ast } = ASTParser.parse(code, 'safe.js');
    const tree = ScopeTree.build(ast, code);
    assert.equal(tree.isInTryCatch(3), true);
  });
});

describe('Praxis Taint Tracker & Dataflow', () => {
  it('identifies direct untrusted input on sink lines', () => {
    const code = 'const result = exec(`ping ${req.query.host}`);';
    const result = TaintTracker.evaluateFinding({
      file: 'server.js',
      line: 1,
      matched: 'exec(`ping ${req.query.host}`)',
      code,
    });
    assert.equal(result.isTainted, true);
    assert.equal(result.isSanitized, false);
    assert.equal(result.confidenceAdjustment, 'confirm');
  });

  it('recognizes active sanitization (parseInt / DOMPurify) and downgrades', () => {
    const code = `
function getProfile(req) {
  const cleanId = parseInt(req.query.id);
  const query = \`SELECT * FROM users WHERE id = \${cleanId}\`;
}
`;
    const result = TaintTracker.evaluateFinding({
      file: 'profile.js',
      line: 4,
      matched: '`SELECT * FROM users WHERE id = ${cleanId}`',
      code,
    });
    assert.equal(result.isSanitized, true);
    assert.equal(result.confidenceAdjustment, 'downgrade');
  });

  it('recognizes comments and static string literals', () => {
    const code = '// db.query(`SELECT * FROM users WHERE id = ${req.body.id}`);';
    const result = TaintTracker.evaluateFinding({
      file: 'test.js',
      line: 1,
      matched: 'db.query',
      code,
    });
    assert.equal(result.isStatic, true);
    assert.equal(result.confidenceAdjustment, 'low');
  });
});

describe('Praxis Guardrail & Defense Framework Detector', () => {
  it('detects NeMo Guardrails and Llama Guard in Python code', () => {
    const code = `
from nemoguardrails import RailsConfig, LLMRails
import llama_guard

rails = LLMRails(RailsConfig.from_path("./config"))
response = rails.generate(messages=[{"role": "user", "content": user_input}])
`;
    const analysis = GuardrailDetector.detect(code);
    assert.equal(analysis.hasGuardrails, true);
    assert.ok(analysis.frameworks.some(f => f.includes('NeMo')));
    // ENG-01: `import llama_guard` with no call site is import-only — it must
    // NOT count as an active guardrail (reported separately instead).
    assert.ok(!analysis.frameworks.some(f => f.includes('Llama Guard')));
    assert.ok(analysis.importedFrameworks.some(f => f.includes('Llama Guard')));
  });

  it('detects Instructor structured output and Zod schemas in JS/TS', () => {
    const code = `
import { z } from 'zod';
const UserSchema = z.object({ name: z.string(), email: z.string().email() });
const validated = UserSchema.safeParse(req.body);
`;
    const analysis = GuardrailDetector.detect(code);
    assert.equal(analysis.hasGuardrails, true);
    assert.ok(analysis.frameworks.some(f => f.includes('Zod')));
  });

  it('marks finding as protected when guardrail wraps the sink', () => {
    const code = `
import { LLMRails } from 'nemoguardrails';
const rails = new LLMRails();
const prompt = \`User: \${userPrompt}\`;
`;
    const finding = {
      rule: 'PROMPT_INJECTION_DIRECT',
      category: 'llm',
      line: 4,
    };
    const protection = GuardrailDetector.checkProtection(finding, code);
    assert.equal(protection.isProtected, true);
    assert.ok(protection.guardrail.includes('NeMo'));
  });
});

describe('Praxis Cross-Module Dataflow & Scope Fixes (v1.3.0)', () => {
  it('detects Python indentation block isolation in ASTParser and ScopeTree', () => {
    const code = [
      'def safe_fn():',
      '    secret = "safe"',
      '    return secret',
      '',
      'def other_fn(user_input):',
      '    return user_input',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'scopes.py');
    const fns = ast.body.filter(n => n.type === NodeType.FUNCTION_DECLARATION);
    assert.equal(fns.length, 2);
    assert.ok(fns[0].range.endLine <= 4, `safe_fn ended at line ${fns[0].range.endLine}`);
    assert.ok(fns[1].range.startLine >= 5, `other_fn started at line ${fns[1].range.startLine}`);

    const scopes = ScopeTree.build(ast, code);
    const fnScopes = scopes.globalScope.children.filter(s => s.type === ScopeType.FUNCTION);
    assert.equal(fnScopes.length, 2);
    assert.ok(fnScopes[0].variables.has('secret'));
    assert.ok(!fnScopes[1].variables.has('secret'));
  });

  it('tracks JS arrow function parameters inside their own ScopeTree function scope', () => {
    const code = [
      'const handler = async (req, res) => {',
      '  const q = req.query.id;',
      '  return q;',
      '};',
      'const plain = 1;',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'route.js');
    const scopes = ScopeTree.build(ast, code);
    const arrowScope = scopes.globalScope.children.find(
      s => s.type === ScopeType.FUNCTION && s.variables.has('req'),
    );
    assert.ok(arrowScope, 'Arrow function scope should record parameter req');
    assert.ok(arrowScope.variables.has('q'));
    assert.ok(!scopes.globalScope.variables.has('req'));
  });

  it('tracks multiline Python += ( ... ) XSS and skips unreachable constant branches', () => {
    const vulnPy = [
      'from flask import Flask, request',
      'def route():',
      '    bar = request.args.get("x")',
      '    RESPONSE = "<html>"',
      '    RESPONSE += (',
      '        f"<body>{bar}</body>"',
      '    )',
      '    return RESPONSE',
    ].join('\n');
    const vulnRes = DataflowAnalyzer.analyzeCode(vulnPy, 'app.py');
    assert.ok(vulnRes.findings.some(f => f.rule === 'DATAFLOW_XSS'));

    const safePy = [
      'from flask import Flask, request',
      'def route():',
      '    bar = request.args.get("x")',
      '    num = 100',
      '    RESPONSE = "safe"',
      '    if (7 * 42) - num > 200:',
      '        RESPONSE = bar',
      '    return RESPONSE',
    ].join('\n');
    const safeRes = DataflowAnalyzer.analyzeCode(safePy, 'safe.py');
    assert.equal(safeRes.findings.filter(f => f.rule === 'DATAFLOW_XSS').length, 0);
  });

  it('traces cross-module helper functions and AI LLM/RAG flows to sinks', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-df-'));
    try {
      const helperPath = path.join(tmpDir, 'helpers.py');
      const appPath = path.join(tmpDir, 'app.py');
      fs.writeFileSync(helperPath, [
        'def wrap_query(val):',
        '    return f"SELECT * FROM users WHERE name = \'{val}\'"',
        'def clean_id(val):',
        '    return int(val)',
      ].join('\n'));
      const appCode = [
        'from flask import request',
        'from helpers import wrap_query, clean_id',
        'def handler(cursor, llm, store):',
        '    u = request.args.get("name")',
        '    q = wrap_query(u)',
        '    cursor.execute(q)',
        '    safe_id = clean_id(u)',
        '    cursor.execute(f"SELECT * FROM t WHERE id = {safe_id}")',
        '    llm_output = llm.chat.completions.create(messages=[{"role":"user","content":u}]).choices[0].message.content',
        '    subprocess.run(llm_output, shell=True)',
        '    docs = store.similarity_search(u)',
        '    llm.invoke(docs)',
      ].join('\n');
      fs.writeFileSync(appPath, appCode);
      const moduleIndex = DataflowAnalyzer.buildModuleIndex([helperPath, appPath]);
      const res = DataflowAnalyzer.analyzeCode(appCode, appPath, moduleIndex);
      assert.ok(res.findings.some(f => f.cwe === 'CWE-89'));
      assert.ok(res.findings.some(f => f.rule === 'DATAFLOW_LLM_OUTPUT_TO_SINK'));
      assert.ok(res.findings.some(f => f.rule === 'DATAFLOW_UNTRUSTED_TO_PROMPT'));
      assert.equal(res.findings.filter(f => f.line === 8).length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('SAST-01: array/object/grouped literal initializers are static, member access is not', () => {
    const code = [
      'const LIST = [1, 2, 3];',
      'const OBJ = { mode: "strict", level: 3 };',
      'const GROUPED = ("constant");',
      'const DYNAMIC = [req.query.id];',
      'const SHORTHAND = { req };',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'config.js');
    const tree = ScopeTree.build(ast, code);
    assert.equal(tree.isVariableStatic('LIST', 1), true);
    assert.equal(tree.isVariableStatic('OBJ', 2), true);
    assert.equal(tree.isVariableStatic('GROUPED', 3), true);
    assert.equal(tree.isVariableStatic('DYNAMIC', 4), false);
    assert.equal(tree.isVariableStatic('SHORTHAND', 5), false);
  });

  it('SAST-01: Python class methods resolve to their FUNCTION scope with params (no class masking)', () => {
    const code = [
      'class Handler:',
      '    def show(self, request):',
      '        name = request.args.get("name")',
      '        return name',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'handler.py');
    const tree = ScopeTree.build(ast, code);
    const fn = tree.getEnclosingFunction(3);
    assert.ok(fn, 'line inside a class method must resolve to the method FUNCTION scope');
    assert.equal(fn.name, 'show');
    assert.deepEqual(fn.params, ['self', 'request']);
  });

  it('SAST-03: dataflow covers axios SSRF, connection.execute SQL, innerHTML, unsafe YAML, weak hash, handler PRNG return', () => {
    const jsCode = [
      'async function proxy(req, connection) {',
      '  const url = req.query.url;',
      '  await axios.get(url);',
      '  connection.execute("SELECT * FROM t WHERE id = " + req.query.id);',
      '  el.innerHTML = req.query.name;',
      '}',
    ].join('\n');
    const jsRes = DataflowAnalyzer.analyzeCode(jsCode, 'proxy.js');
    assert.ok(jsRes.findings.some(f => f.rule === 'DATAFLOW_SSRF' && f.cwe === 'CWE-918'), 'axios SSRF');
    assert.ok(jsRes.findings.some(f => f.rule === 'DATAFLOW_SQL_INJECTION'), 'connection.execute SQL');
    assert.ok(jsRes.findings.some(f => f.rule === 'DATAFLOW_XSS'), 'innerHTML assignment');

    const pyCode = [
      'import yaml, hashlib',
      'from flask import request',
      '@app.route("/x")',
      'def handler():',
      '    data = yaml.unsafe_load(request.data)',
      '    password_token = hashlib.md5(request.form["pw"].encode()).hexdigest()',
      '    return str(random.random())',
    ].join('\n');
    const pyRes = DataflowAnalyzer.analyzeCode(pyCode, 'handler.py');
    assert.ok(pyRes.findings.some(f => f.rule === 'DATAFLOW_UNSAFE_DESERIALIZATION'), 'yaml.unsafe_load');
    assert.ok(pyRes.findings.some(f => f.rule === 'DATAFLOW_WEAK_HASH' && f.cwe === 'CWE-328'), 'md5 on password');
    assert.ok(pyRes.findings.some(f => f.rule === 'DATAFLOW_WEAK_PRNG'), 'random returned from web handler');
  });

  it('CORE-17: destructured locals inherit taint (const {url} = req.query; fetch(url))', () => {
    const jsCode = [
      'async function proxy(req) {',
      '  const { url } = req.query;',
      '  await fetch(url);',
      '}',
    ].join('\n');
    const res = DataflowAnalyzer.analyzeCode(jsCode, 'proxy.js');
    assert.ok(res.findings.some(f => f.rule === 'DATAFLOW_SSRF'), 'destructured url must carry req.query taint into fetch sink');
  });

  it('SAST-02: module index tolerates Python *args/**kwargs parameter names', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-df-varargs-'));
    try {
      const f = path.join(tmpDir, 'helpers.py');
      fs.writeFileSync(f, [
        'def collect(*args, **kwargs):',
        '    return args[0]',
        'def plain(x):',
        '    return x',
      ].join('\n'));
      assert.doesNotThrow(() => DataflowAnalyzer.buildModuleIndex([f]));
      const idx = DataflowAnalyzer.buildModuleIndex([f]);
      assert.ok(idx.has('collect'));
      assert.equal(idx.get('collect').propagates, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('evaluates space-separated and comma-separated GHSA semver ranges accurately', () => {
    assert.equal(matchesGhsaRange('1.2.0', '>= 1.0.0 < 1.2.5'), true);
    assert.equal(matchesGhsaRange('1.2.5', '>= 1.0.0 < 1.2.5'), false);
    assert.equal(matchesGhsaRange('0.9.9', '>= 1.0.0 < 1.2.5'), false);
    assert.equal(matchesGhsaRange('2.1.0', '>=2.0.0, <2.2.0'), true);
  });
});

describe('Praxis Cross-Module Dataflow — import resolution (CORE-11)', () => {
  it('resolves aliased imports to their defining module (python)', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-df-import-'));
    try {
      const helperPath = path.join(tmpDir, 'helpers.py');
      const appPath = path.join(tmpDir, 'app.py');
      fs.writeFileSync(helperPath, [
        'def wrap_query(val):',
        '    return f"SELECT * FROM users WHERE name = \'{val}\'"',
        'def clean_id(val):',
        '    return int(val)',
      ].join('\n'));
      const appCode = [
        'from flask import request',
        'from helpers import wrap_query as wq, clean_id as ci',
        'def handler(cursor):',
        '    u = request.args.get("name")',
        '    q = wq(u)',
        '    cursor.execute(q)',
        '    safe_id = ci(u)',
        '    cursor.execute(f"SELECT * FROM t WHERE id = {safe_id}")',
      ].join('\n');
      fs.writeFileSync(appPath, appCode);
      const moduleIndex = DataflowAnalyzer.buildModuleIndex([helperPath, appPath]);
      const res = DataflowAnalyzer.analyzeCode(appCode, appPath, moduleIndex);
      assert.ok(res.findings.some(f => f.cwe === 'CWE-89'), 'aliased wrap_query taint must reach SQL sink');
      assert.equal(res.findings.filter(f => f.line === 8).length, 0, 'aliased clean_id sanitizer must clear taint');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('resolves namespace imports (helpers.wrap_query) in JS', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-df-import-js-'));
    try {
      const helperPath = path.join(tmpDir, 'helpers.js');
      const appPath = path.join(tmpDir, 'app.js');
      fs.writeFileSync(helperPath, [
        'export function buildQuery(val) {',
        '  return "SELECT * FROM users WHERE name = \'" + val + "\'";',
        '}',
        'export function cleanId(val) {',
        '  return parseInt(val, 10);',
        '}',
      ].join('\n'));
      const appCode = [
        "import * as helpers from './helpers.js';",
        'function handler(req, db) {',
        '  const u = req.query.name;',
        '  const q = helpers.buildQuery(u);',
        '  db.query(q);',
        '  const safeId = helpers.cleanId(u);',
        '  db.query("SELECT * FROM t WHERE id = " + safeId);',
        '}',
      ].join('\n');
      fs.writeFileSync(appPath, appCode);
      const moduleIndex = DataflowAnalyzer.buildModuleIndex([helperPath, appPath]);
      const res = DataflowAnalyzer.analyzeCode(appCode, appPath, moduleIndex);
      assert.ok(res.findings.some(f => f.cwe === 'CWE-89'), 'namespace-resolved buildQuery taint must reach SQL sink');
      assert.equal(res.findings.filter(f => f.line === 7).length, 0, 'namespace-resolved cleanId must clear taint');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('does not guess when two modules define the same bare function differently', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-df-collide-'));
    try {
      const aPath = path.join(tmpDir, 'a_helpers.py');
      const bPath = path.join(tmpDir, 'b_helpers.py');
      fs.writeFileSync(aPath, 'def transform(val):\n    return int(val)\n');
      fs.writeFileSync(bPath, 'def transform(val):\n    return f"SELECT {val}"\n');
      const appPath = path.join(tmpDir, 'app.py');
      const appCode = [
        'def handler(cursor, val):',
        '    q = transform(val)',
        '    cursor.execute(q)',
      ].join('\n');
      fs.writeFileSync(appPath, appCode);
      const moduleIndex = DataflowAnalyzer.buildModuleIndex([aPath, bPath, appPath]);
      assert.equal(moduleIndex.get('transform')?.ambiguous, true);
      const res = DataflowAnalyzer.analyzeCode(appCode, appPath, moduleIndex);
      assert.equal(res.findings.some(f => f.cwe === 'CWE-89'), false, 'ambiguous bare call must not inherit either summary');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('Praxis Parser Scope Completion (CORE-12)', () => {
  it('scopes JS shorthand class methods with params and locals', () => {
    const code = [
      'class Handler {',
      '  show(req, res) {',
      '    const name = req.query.name;',
      '    return name;',
      '  }',
      '}',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'handler.js');
    const tree = ScopeTree.build(ast, code);
    const fn = tree.getEnclosingFunction(3);
    assert.ok(fn, 'line inside shorthand method must resolve to its FUNCTION scope');
    assert.equal(fn.name, 'show');
    assert.deepEqual(fn.params, ['req', 'res']);
    assert.equal(tree.isVariableStatic('name', 3), false);
    assert.equal(tree.globalScope.lookupVariable('name'), null, 'method locals must not bleed into global scope');
  });

  it('scopes Python with-targets to the with block', () => {
    const code = [
      'def readit(p):',
      '    with open(p) as fh:',
      '        data = fh.read()',
      '    return fh',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'reader.py');
    const tree = ScopeTree.build(ast, code);
    const inside = tree.getScopeAt(3);
    assert.ok(inside.lookupVariable('fh'), 'with-target must be visible inside the with body');
    assert.equal(tree.getScopeAt(4).lookupVariable('fh'), null, 'with-target must not leak past the with block');
  });

  it('scopes try-body declarations inside TRY_CATCH instead of the parent scope', () => {
    const code = [
      'function run() {',
      '  try {',
      '    const token = makeToken();',
      '    use(token);',
      '  } catch (e) {',
      '    log(e);',
      '  }',
      '}',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'run.js');
    const tree = ScopeTree.build(ast, code);
    assert.equal(tree.isInTryCatch(3), true);
    const fn = tree.getEnclosingFunction(4);
    assert.ok(fn);
    assert.equal(tree.getScopeAt(4).lookupVariable('token')?.kind, 'const');
    assert.equal(tree.globalScope.lookupVariable('token'), null);
    assert.equal(fn.lookupVariable('token'), null, 'try-local must not-register on the enclosing function scope');
  });

  it('scopes callback arrows passed as call arguments, with closure lookup', () => {
    const code = [
      'function register(app) {',
      '  const prefix = "/api";',
      '  app.get("/x", (req, res) => {',
      '    const name = req.query.name;',
      '    return prefix + name;',
      '  });',
      '}',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'routes.js');
    const tree = ScopeTree.build(ast, code);
    const cb = tree.getEnclosingFunction(4);
    assert.ok(cb, 'callback param scope must win at the callback body line');
    assert.equal(cb.name, '(callback)');
    assert.deepEqual(cb.params, ['req', 'res']);
    assert.equal(cb.lookupVariable('name')?.kind, 'const');
    assert.equal(cb.lookupVariable('prefix')?.kind, 'const', 'closure must resolve enclosing function locals');
    assert.equal(tree.globalScope.lookupVariable('name'), null);
  });

  it('scopes object-literal shorthand methods', () => {
    const code = [
      'const handler = {',
      '  show(req, res) {',
      '    const id = req.params.id;',
      '    return id;',
      '  }',
      '};',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'handler.js');
    const tree = ScopeTree.build(ast, code);
    const fn = tree.getEnclosingFunction(3);
    assert.ok(fn);
    assert.equal(fn.name, 'show');
    assert.deepEqual(fn.params, ['req', 'res']);
    assert.equal(tree.globalScope.lookupVariable('id'), null);
  });

  it('scopes assignment-target arrows (exports.handler = (req, res) => {...})', () => {
    const code = [
      'exports.handler = (req, res) => {',
      '  const token = req.headers.authorization;',
      '  return token;',
      '};',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'handler.js');
    const tree = ScopeTree.build(ast, code);
    const fn = tree.getEnclosingFunction(2);
    assert.ok(fn);
    assert.equal(fn.name, '(callback)');
    assert.deepEqual(fn.params, ['req', 'res']);
  });
});

describe('ENG-01 unified taint engine', () => {
  it('guardrail import-only is NOT protected; active usage IS', () => {
    const importOnly = [
      "from nemoguardrails import LLMRails, RailsConfig",
      "response = client.chat.completions.create(messages=[{'role':'user','content': user_input}])",
    ].join('\n');
    const a1 = GuardrailDetector.detect(importOnly);
    assert.equal(a1.hasGuardrails, false);
    assert.ok(a1.importedFrameworks.some(f => f.includes('NeMo')));
    const prot1 = GuardrailDetector.checkProtection({ rule: 'LLM_UNVALIDATED_PROMPT_CONCAT', category: 'llm', line: 2 }, importOnly);
    assert.equal(prot1.isProtected, false);

    const active = [
      "from nemoguardrails import LLMRails, RailsConfig",
      'rails = LLMRails(RailsConfig.from_path("./config"))',
      "response = rails.generate(messages=[{'role':'user','content': user_input}])",
    ].join('\n');
    const a2 = GuardrailDetector.detect(active);
    assert.equal(a2.hasGuardrails, true);
    const prot2 = GuardrailDetector.checkProtection({ rule: 'LLM_UNVALIDATED_PROMPT_CONCAT', category: 'llm', line: 3 }, active);
    assert.equal(prot2.isProtected, true);
  });

  it('verifier does not confirm on post-line or upstream process.env', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-eng01-'));
    try {
      const file = path.join(dir, 'app.js');
      const verifier = new VerifierAgent();
      const check = (code, line) => {
        fs.writeFileSync(file, code);
        const [f] = verifier.verify([{ file, line, severity: 'high', rule: 'CODE_INJECTION_EVAL', matched: 'eval(x)', title: 't', confidence: 'high' }]);
        return f.verified;
      };
      // process.env AFTER the finding line must not confirm.
      assert.notEqual(check('const x = "static";\neval(x);\nconst t = process.env.TOKEN;\n', 2), true);
      // process.env BEFORE the finding line must not confirm either (config ≠ attacker input).
      assert.notEqual(check('const t = process.env.TOKEN;\nconst x = "static";\neval(x);\n', 3), true);
      // Positive control: real user input upstream confirms.
      assert.equal(check('const x = req.body.code;\neval(x);\n', 2), true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('taint tracker: unrelated sanitizer does not clear a tainted sink var', () => {
    const code = [
      'function h(req) {',
      '  const raw = req.query.b;',
      '  const clean = parseInt(req.query.a);',
      '  const q = `SELECT * FROM t WHERE x = ${raw}`;',
      '}',
    ].join('\n');
    const result = TaintTracker.evaluateFinding({ file: 'h.js', line: 4, matched: 'SELECT * FROM t WHERE x = ${raw}', code });
    assert.equal(result.isTainted, true);
    assert.equal(result.isSanitized, false);
  });

  it('taint tracker: source + sanitizer on same line is sanitized (dataflow-consistent)', () => {
    const code = 'const id = parseInt(req.query.id);';
    const result = TaintTracker.evaluateFinding({ file: 'h.js', line: 1, matched: 'parseInt(req.query.id)', code });
    assert.equal(result.isSanitized, true);
    assert.equal(result.isTainted, false);
  });

  it('dataflow: multi-line sink call joining traces taint', () => {
    const code = [
      'function h(req) {',
      '  const code = req.body.code;',
      '  eval(',
      '    code',
      '  );',
      '}',
    ].join('\n');
    const res = DataflowAnalyzer.analyzeCode(code, 'h.js');
    assert.ok(res.findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'), JSON.stringify(res.findings.map(f => f.rule)));
  });

  it('dataflow: JS arrow env isolation — outer taint does not bleed into inner arrow', () => {
    const bleed = [
      'function outer(req) {',
      '  const x = req.query.id;',
      '  const helper = () => {',
      '    const q = `SELECT * FROM t WHERE id = ${x}`;',
      '    db.execute(q);',
      '  };',
      '  helper();',
      '}',
    ].join('\n');
    const resBleed = DataflowAnalyzer.analyzeCode(bleed, 'outer.js');
    assert.ok(!resBleed.findings.some(f => f.rule === 'DATAFLOW_SQL_INJECTION'), 'outer-scope taint must not bleed into nested arrow');

    const inside = [
      'const handler = (req) => {',
      '  const id = req.query.id;',
      '  const q = `SELECT * FROM t WHERE id = ${id}`;',
      '  db.execute(q);',
      '};',
    ].join('\n');
    const resInside = DataflowAnalyzer.analyzeCode(inside, 'handler.js');
    assert.ok(resInside.findings.some(f => f.rule === 'DATAFLOW_SQL_INJECTION'), 'taint+sink inside one arrow must trace');
  });

  it('dataflow: nested Python def env isolation', () => {
    const bleed = [
      'def outer(request):',
      '    data = request.args.get("q")',
      '    def inner():',
      '        q = f"SELECT * FROM t WHERE x = {data}"',
      '        cursor.execute(q)',
      '    inner()',
    ].join('\n');
    const res = DataflowAnalyzer.analyzeCode(bleed, 'outer.py');
    assert.ok(!res.findings.some(f => f.rule === 'DATAFLOW_SQL_INJECTION'), 'outer taint must not bleed into nested def');
  });

  it('dataflow: function summaries scope source detection to the return expression', () => {
    // Homedir-formatted helper: body-chunk source mentions must not make it
    // "return source" (release:check self-scan regression guard).
    const homedir = [
      "const path = require('path');",
      "const os = require('os');",
      "const feedPath = () => path.join(os.homedir(), '.praxis', 'feed.json');",
      'function load() { return JSON.parse(fs.readFileSync(feedPath(), "utf-8")); }',
    ].join('\n');
    const r1 = DataflowAnalyzer.analyzeCode(homedir, 'feed.js');
    assert.ok(!r1.findings.some(f => f.rule === 'DATAFLOW_PATH_TRAVERSAL'), `homedir helper must not taint: ${r1.findings.map(f => f.rule).join(',')}`);

    // Arg-parser returning its opts object: process.argv inside the body
    // must not make the returned opts a "source".
    const argParser = [
      'function parseArgs(argv) {',
      '  const opts = { out: "dist" };',
      '  for (let i = 0; i < argv.length; i++) { if (argv[i] === "--out") opts.out = argv[i + 1]; }',
      '  return opts;',
      '}',
      'const opts = parseArgs(process.argv.slice(2));',
      'fs.writeFileSync(opts.out + "/summary.json", "{}");',
    ].join('\n');
    const r2 = DataflowAnalyzer.analyzeCode(argParser, 'cli.js');
    assert.ok(!r2.findings.some(f => f.rule === 'DATAFLOW_PATH_TRAVERSAL'), `arg-parser opts must not taint: ${r2.findings.map(f => f.rule).join(',')}`);

    // Positive control: return-expression source still propagates via the
    // module index (analyzeFiles path).
    const srcFn = [
      'function getQ(req) {',
      '  return req.query.q;',
      '}',
      'function load(req) {',
      '  const q = getQ(req);',
      '  return eval(q);',
      '}',
    ].join('\n');
    const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-dfsum-'));
    try {
      const srcFile = path.join(srcDir, 'src.js');
      fs.writeFileSync(srcFile, srcFn + '\n');
      const idx = DataflowAnalyzer.buildModuleIndex([srcFile]);
      const r3 = DataflowAnalyzer.analyzeCode(srcFn, srcFile, idx);
      assert.ok(r3.findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'), `return-source helper must still trace: ${r3.findings.map(f => f.rule).join(',')}`);
    } finally {
      fs.rmSync(srcDir, { recursive: true, force: true });
    }
  });

  it('dataflow: analyzeFiles memoizes per file signature and invalidates on change', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-dfcache-'));
    try {
      const f = path.join(dir, 'a.py');
      fs.writeFileSync(f, 'def h(request):\n    q = request.args.get("q")\n    cursor.execute(f"SELECT {q}")\n');
      const r1 = DataflowAnalyzer.analyzeFiles([f]);
      const r2 = DataflowAnalyzer.analyzeFiles([f]);
      assert.strictEqual(r1, r2, 'second call with unchanged files must hit the memo');
      fs.writeFileSync(f, 'def h(request):\n    cursor.execute("SELECT 1")\n');
      const r3 = DataflowAnalyzer.analyzeFiles([f]);
      assert.notStrictEqual(r3, r1, 'changed file (mtime/size) must invalidate the memo');
      assert.equal(r3.findings.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
