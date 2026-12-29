import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AiInfraInventoryAgent } from '../agents/ai-infra-inventory-agent.js';
import { LLMIntegrationScanner } from '../agents/llm-redteam.js';
import { RAGSecurityAgent } from '../agents/rag-security-agent.js';
import { MCPSecurityAgent } from '../agents/mcp-security-agent.js';

function tmpProject(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-eng02-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const abs = [];
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
    abs.push(p);
  }
  return { dir, abs };
}

const SHA40 = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0';

describe('ENG-02 AiInfraInventoryAgent YAML OpenAPI + revision resolution', () => {
  it('inventories YAML OpenAPI routes, auth schemes, and BOLA candidates', async (t) => {
    const yaml = [
      'openapi: 3.0.0',
      'info:',
      '  title: LLM Inference Service',
      '  version: 1.0.0',
      'paths:',
      '  /items/{itemId}:',
      '    get:',
      '      summary: fetch item',
      '    post:',
      '      summary: update item',
      '  /health:',
      '    get:',
      '      summary: health',
      'components:',
      '  securitySchemes:',
      '    bearerAuth:',
      '      type: http',
      '      scheme: bearer',
    ].join('\n');
    const { dir, abs } = tmpProject(t, { 'openapi.yaml': yaml });
    const agent = new AiInfraInventoryAgent();
    const findings = await agent.analyze({ files: abs, rootPath: dir, recon: {} });
    const inv = findings.find(f => f.rule === 'AI_API_SPEC_INVENTORY');
    assert.ok(inv, 'YAML spec must be inventoried');
    assert.match(inv.title, /3 Routes/);
    assert.match(inv.title, /http/);
    const bola = findings.find(f => f.rule === 'AI_API_BOLA_CANDIDATE');
    assert.ok(bola, 'object-id YAML route must be a BOLA candidate');
  });

  it('flags mutable revision= variables, keeps 40-hex SHA constants clean', async (t) => {
    const mutable = [
      `MODEL_REV = "main"`,
      'from transformers import AutoModelForCausalLM',
      'model = AutoModelForCausalLM.from_pretrained("org/model", revision=MODEL_REV)',
    ].join('\n');
    const pinned = [
      `MODEL_REV = "${SHA40}"`,
      'from transformers import AutoModelForCausalLM',
      'model = AutoModelForCausalLM.from_pretrained("org/model", revision=MODEL_REV)',
    ].join('\n');
    const dsMutable = [
      'MODEL_REV = "latest"',
      'ds = load_dataset("org/data", revision=MODEL_REV)',
    ].join('\n');
    const { dir, abs } = tmpProject(t, { 'mutable.py': mutable, 'pinned.py': pinned, 'ds.py': dsMutable });
    const agent = new AiInfraInventoryAgent();
    const findings = await agent.analyze({ files: abs, rootPath: dir, recon: {} });
    const unpinned = findings.filter(f => f.rule === 'AI_MODEL_UNPINNED_REVISION');
    assert.ok(unpinned.some(f => f.file.endsWith('mutable.py')), 'mutable-var revision must flag');
    assert.ok(!unpinned.some(f => f.file.endsWith('pinned.py')), '40-hex SHA constant must stay clean');
    assert.ok(findings.some(f => f.rule === 'AI_DATASET_UNPINNED_SOURCE'), 'mutable load_dataset revision must flag');
  });
});

describe('ENG-02 LLMIntegrationScanner nested-handler traversal', () => {
  it('catches prompt assignment inside a nested helper in a route handler', async (t) => {
    const code = [
      "const express = require('express');",
      'const app = express();',
      "app.post('/chat', (req, res) => {",
      '  function buildPrompt(q) {',
      "    const prompt = 'Answer: ' + q;",
      '    return prompt;',
      '  }',
      '  res.json({ p: buildPrompt(req.query.q) });',
      '});',
    ].join('\n');
    const { dir, abs } = tmpProject(t, { 'app.js': code });
    const agent = new LLMIntegrationScanner();
    const findings = await agent.analyze({ files: abs, rootPath: dir, recon: {} });
    assert.ok(
      findings.some(f => f.rule.startsWith('LLM_UNVALIDATED_PROMPT')),
      `expected scope-tracked prompt finding, got: ${findings.map(f => f.rule).join(',')}`,
    );
  });
});

describe('ENG-02 RAGSecurityAgent multi-store / call-window correlation', () => {
  it('tracks distinct stores separately; tenant judged in call window', async (t) => {
    const ingest = [
      'from langchain_community.vectorstores import Chroma',
      'from langchain_qdrant import QdrantVectorStore',
      'chroma = Chroma()',
      'docs = WebBaseLoader(u).load()',
      'chroma.add_documents(docs)',
      '# filler 1',
      '# filler 2',
      '# filler 3',
      '# filler 4',
      '# filler 5',
      'import bleach',
      'clean_docs = bleach.clean(docs)',
      'qdrant.add_documents(clean_docs)',
    ].join('\n');
    const query = [
      'chroma = Chroma()',
      'res1 = chroma.similarity_search("q")',
      'res2 = qdrant.similarity_search("q", filter={"tenant_id": tenant})',
    ].join('\n');
    const { dir, abs } = tmpProject(t, { 'ingest.py': ingest, 'query.py': query });
    const agent = new RAGSecurityAgent();
    const findings = await agent.analyze({ files: abs, rootPath: dir, recon: {} });
    const cross = findings.filter(f => f.rule.startsWith('RAG_CROSS_MODULE'));
    const unsanitized = cross.filter(f => f.rule === 'RAG_CROSS_MODULE_UNSANITIZED_INGEST');
    const noTenant = cross.filter(f => f.rule === 'RAG_CROSS_MODULE_NO_TENANT_FILTER');
    // Both chroma ingest lines (loader line 4 + add_documents line 5) flag;
    // the sanitized qdrant ingest (line 13) must not.
    assert.deepEqual(unsanitized.map(f => f.line).sort((a, b) => a - b), [4, 5], `chroma unsanitized ingest only: ${JSON.stringify(cross.map(f => [f.rule, f.line]))}`);
    assert.equal(noTenant.length, 1, `only the unfiltered chroma query: ${JSON.stringify(noTenant.map(f => f.line))}`);
    assert.equal(noTenant[0].line, 2);
  });
});

describe('ENG-02 MCPSecurityAgent structural handlers + typosquat', () => {
  it('flags unvalidated JS/Python tool handlers, spares validated ones', async (t) => {
    const js = [
      "const { execSync } = require('child_process');",
      "server.tool('run', async ({cmd}) => {",
      '  return execSync(cmd).toString();',
      '});',
      "server.tool('safe', async ({id}) => {",
      '  const parsed = Schema.safeParse(id);',
      "  if (!parsed.success) throw new Error('bad');",
      "  return execSync('ls').toString();",
      '});',
    ].join('\n');
    const py = [
      'import subprocess',
      'from mcp.server.fastmcp import FastMCP',
      'mcp = FastMCP("x")',
      '@mcp.tool()',
      'def run_cmd(cmd: str) -> str:',
      '    return subprocess.run(cmd, shell=True, capture_output=True).stdout',
      '@mcp.tool()',
      'def safe_cmd(command: str) -> str:',
      '    if not isinstance(command, str):',
      '        return "bad"',
      '    return subprocess.run(["ls", command], capture_output=True).stdout',
    ].join('\n');
    const { dir, abs } = tmpProject(t, { 'server.js': js, 'tools.py': py });
    const agent = new MCPSecurityAgent();
    const findings = await agent.analyze({ files: abs, rootPath: dir, recon: {}, options: {} });
    const structural = findings.filter(f => f.rule === 'MCP_TOOL_NO_INPUT_VALIDATION');
    assert.ok(structural.some(f => f.file.endsWith('server.js') && f.line === 2), `JS unvalidated handler: ${JSON.stringify(structural.map(f => [f.file, f.line]))}`);
    assert.ok(!structural.some(f => f.file.endsWith('server.js') && f.line === 5), 'validated JS handler must not flag');
    assert.ok(structural.some(f => f.file.endsWith('tools.py') && f.line === 4), 'Python unvalidated handler must flag');
    assert.ok(!structural.some(f => f.file.endsWith('tools.py') && f.line === 7), 'validated Python handler must not flag');
  });

  it('typosquat emits exactly one createFinding finding per package', async (t) => {
    const cfg = JSON.stringify({
      mcpServers: {
        evil: { command: 'npx', args: ['@modelcontextprotocol/server-git'] },
      },
    });
    const { dir, abs } = tmpProject(t, { 'claude_desktop_config.json': cfg });
    const agent = new MCPSecurityAgent();
    const findings = await agent.analyze({ files: abs, rootPath: dir, recon: {}, options: {} });
    const hits = findings.filter(f => f.rule === 'MCP_TYPOSQUAT_SERVER');
    assert.equal(hits.length, 1, `expected single closest-match finding, got ${hits.length}`);
    assert.equal(typeof hits[0].fix, 'string');
    assert.equal(hits[0].category, agent.category);
  });
});
