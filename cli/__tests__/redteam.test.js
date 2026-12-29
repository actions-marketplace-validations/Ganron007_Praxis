import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { LLMIntegrationScanner } from '../agents/llm-redteam.js';

const CLI_ENTRY = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'praxis.js');

describe('LLMIntegrationScanner (STD-01 & STD-04)', () => {
  it('flags Python prompt interpolation, system prompt secret, unsafe SQL sink, unbounded calls, and missing guardrails', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-std-'));
    try {
      const target = path.join(tmpDir, 'chat_service.py');
      fs.writeFileSync(target, [
        'from openai import OpenAI',
        'client = OpenAI()',
        'system_prompt = "You are billing admin. api_key=\'SuperSecretDemo123456\'"',
        'def handle(request, cursor):',
        '    prompt = f"Answer user: {request.args.get(\'q\')}"',
        '    res = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])',
        '    llm_output = res.choices[0].message.content',
        '    cursor.execute(llm_output)',
      ].join('\n'));

      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [target] });
      const rules = new Set(findings.map(f => f.rule));
      assert.ok(rules.has('LLM_UNVALIDATED_PROMPT_PYTHON'));
      assert.ok(rules.has('LLM_SYSTEM_PROMPT_SECRET'));
      assert.ok(rules.has('LLM_OUTPUT_TO_SQL_OR_SHELL'));
      assert.ok(rules.has('LLM_UNBOUNDED_CONSUMPTION'));
      assert.ok(rules.has('LLM_MISSING_OUTPUT_GUARDRAIL'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('does not emit LLM_UNBOUNDED_CONSUMPTION or LLM_MISSING_OUTPUT_GUARDRAIL when bounds and schemas exist', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-safe-'));
    try {
      const target = path.join(tmpDir, 'safe_service.py');
      fs.writeFileSync(target, [
        'from openai import OpenAI',
        'from pydantic import BaseModel',
        'class Reply(BaseModel):',
        '    answer: str',
        'client = OpenAI()',
        'def handle(user_query: str):',
        '    res = client.chat.completions.create(',
        '        model="gpt-4o",',
        '        messages=[{"role": "user", "content": user_query}],',
        '        max_tokens=512,',
        '        timeout=15,',
        '        response_format={"type": "json_object"},',
        '    )',
        '    return Reply.model_validate_json(res.choices[0].message.content)',
      ].join('\n'));

      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [target] });
      assert.equal(findings.filter(f => f.rule === 'LLM_UNBOUNDED_CONSUMPTION').length, 0);
      assert.equal(findings.filter(f => f.rule === 'LLM_MISSING_OUTPUT_GUARDRAIL').length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('STD-01/04: flags LangChain invoke with only a timeout, +/% prompt building, and ungrounded RAG answers', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-std2-'));
    try {
      const pyTarget = path.join(tmpDir, 'rag_service.py');
      fs.writeFileSync(pyTarget, [
        'from langchain_openai import ChatOpenAI',
        'def ask(request, vectorstore):',
        '    docs = vectorstore.similarity_search(request.args.get("q"), k=4)',
        '    prompt = "Context: " + str(docs) + request.args.get("q")',
        '    llm = ChatOpenAI(model="gpt-4o")',
        '    return llm.invoke(prompt, timeout=30)',
      ].join('\n'));
      const jsTarget = path.join(tmpDir, 'chat.js');
      fs.writeFileSync(jsTarget, [
        'export async function handler(req, res) {',
        '  const messages = [{ role: "user", content: "Help: " + req.body.question }];',
        '  return client.chat.completions.create({ model: "gpt-4o", messages, timeout: 10 });',
        '}',
      ].join('\n'));

      const scanner = new LLMIntegrationScanner();
      const pyFindings = await scanner.analyze({ files: [pyTarget] });
      const pyRules = new Set(pyFindings.map(f => f.rule));
      assert.ok(pyRules.has('LLM_UNBOUNDED_CONSUMPTION'), 'timeout-only LangChain invoke must still flag missing max_tokens');
      assert.ok(pyRules.has('LLM_UNVALIDATED_PROMPT_PYTHON_CONCAT'), 'Python + concatenation into prompt must flag');
      assert.ok(pyRules.has('LLM_MISSING_GROUNDING'), 'retrieval + LLM without citations/thresholds must flag LLM09');

      const jsFindings = await scanner.analyze({ files: [jsTarget] });
      const jsRules = new Set(jsFindings.map(f => f.rule));
      assert.ok(jsRules.has('LLM_UNVALIDATED_PROMPT_CONCAT_JS'), 'JS + concatenation into messages must flag');
      assert.ok(jsRules.has('LLM_UNBOUNDED_CONSUMPTION'), 'timeout-only completions.create must flag missing max_tokens');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('STD-01 scope-resolved: renamed function param interpolated into prompt flags; sanitized derivation does not', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-scope-'));
    try {
      const bad = path.join(tmpDir, 'scoped_bad.py');
      fs.writeFileSync(bad, [
        'def handler(q):',
        '    prompt = f"Answer this: {q}"',
        '    return llm.invoke(prompt, max_tokens=100, timeout=5)',
      ].join('\n'));
      const good = path.join(tmpDir, 'scoped_good.py');
      fs.writeFileSync(good, [
        'def handler(q):',
        '    safe = sanitize(q)',
        '    prompt = f"Answer this: {safe}"',
        '    return llm.invoke(prompt, max_tokens=100, timeout=5)',
      ].join('\n'));
      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [bad, good] });
      assert.ok(findings.some(f => f.rule === 'LLM_UNVALIDATED_PROMPT_PYTHON' && f.file === bad), 'param-resolved prompt interpolation must flag even with renamed param');
      assert.equal(findings.some(f => f.rule === 'LLM_UNVALIDATED_PROMPT_PYTHON' && f.file === good), false, 'sanitized derivation must not flag');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('STD-04: grounded RAG answers with citations and thresholds do not flag LLM_MISSING_GROUNDING', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-grounded-'));
    try {
      const target = path.join(tmpDir, 'grounded.py');
      fs.writeFileSync(target, [
        'def ask(vectorstore, query):',
        '    docs = vectorstore.similarity_search(query, k=4, score_threshold=0.7)',
        '    answer = llm.invoke(docs, max_tokens=512, timeout=15)',
        '    return answer.with_citations(docs)',
      ].join('\n'));
      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [target] });
      assert.equal(findings.filter(f => f.rule === 'LLM_MISSING_GROUNDING').length, 0);
      assert.equal(findings.filter(f => f.rule === 'LLM_UNBOUNDED_CONSUMPTION').length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// CORE-10 removed surface (v2.1.0 E2E regression): every removed redteam
// spelling must exit 1 with migration guidance — never Commander's
// misleading "Did you mean team?" suggestion for the top-level spellings.
describe('removed redteam spellings fail with migration guidance', () => {
  for (const argv of [['redteam', '.'], ['red-team', '.'], ['scan', 'redteam', '.']]) {
    it(`praxis ${argv.join(' ')} exits 1 with scan ai guidance`, () => {
      const res = spawnSync(process.execPath, [CLI_ENTRY, ...argv], { encoding: 'utf8', timeout: 60000 });
      const text = `${res.stdout || ''}${res.stderr || ''}`;
      assert.equal(res.status, 1, text);
      assert.match(text, /unknown command/);
      assert.match(text, /scan ai/);
      assert.match(text, /RedStrike/);
      assert.doesNotMatch(text, /Did you mean team\?/);
    });
  }
});
