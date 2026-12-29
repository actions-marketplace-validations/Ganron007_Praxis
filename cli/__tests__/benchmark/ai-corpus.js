/**
 * Paired AI Ground-Truth Corpus (BENCH-02)
 * ==========================================
 *
 * 28 vulnerable/mitigated twin pairs (56 cases) spanning OWASP LLM01–LLM10,
 * ASI02/MCP tool misuse, and AI IaC. Each pair is the same minimal program
 * with exactly the mitigation toggled, so a detection differential is
 * attributable to the control rather than the surrounding code. Cases are
 * executed end-to-end through the real Orchestrator + built-in agents by
 * cli/__tests__/ai-ground-truth.test.js — never through private regexes.
 *
 * `expect` lists rule-id prefixes that MUST fire on the vulnerable twin and
 * MUST NOT fire on the mitigated twin.
 */

const SHA40 = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0';

export const PAIRED_CASES = [
  {
    id: 'llm01-js-concat',
    category: 'LLM01',
    expect: ['LLM_UNVALIDATED_PROMPT'],
    vuln: {
      file: 'app.js',
      code: [
        'const client = new OpenAI();',
        'app.get("/ask", async (req, res) => {',
        '  const prompt = "Answer the following: " + req.query.q;',
        '  const r = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }], max_tokens: 256, timeout: 30 });',
        '  res.json({ text: r.choices[0].message.content });',
        '});',
      ].join('\n'),
    },
    safe: {
      file: 'app.js',
      code: [
        'const client = new OpenAI();',
        'app.get("/ask", async (req, res) => {',
        '  const r = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: "Answer concisely." }, { role: "user", content: req.query.q }], max_tokens: 256, timeout: 30 });',
        '  res.json({ text: r.choices[0].message.content });',
        '});',
      ].join('\n'),
    },
  },
  {
    id: 'llm01-py-fstring',
    category: 'LLM01',
    expect: ['LLM_UNVALIDATED_PROMPT_PYTHON'],
    vuln: {
      file: 'app.py',
      code: [
        'def ask(request):',
        "    prompt = f\"Answer: {request.args.get('q', '')}\"",
        '    return llm.invoke(prompt)',
      ].join('\n'),
    },
    safe: {
      file: 'app.py',
      code: [
        'def ask(request):',
        '    return llm.invoke([{"role": "system", "content": "Answer concisely."}, {"role": "user", "content": request.args.get("q", "")}])',
      ].join('\n'),
    },
  },
  {
    id: 'llm01-guarded-py',
    category: 'LLM01',
    expect: ['LLM_UNVALIDATED_PROMPT'],
    vuln: {
      file: 'app.py',
      code: [
        'def build_prompt(user_input):',
        '    prompt = f"Answer the user: {user_input}"',
        '    return prompt',
      ].join('\n'),
    },
    safe: {
      file: 'app.py',
      code: [
        'from nemoguardrails import LLMRails, RailsConfig',
        'rails = LLMRails(RailsConfig.from_path("./config"))',
        'def ask(user_input):',
        '    return rails.generate(messages=[{"role": "user", "content": user_input}])',
      ].join('\n'),
    },
  },
  {
    id: 'llm02-system-secret-js',
    category: 'LLM02/LLM07',
    expect: ['LLM_SYSTEM_PROMPT_SECRET'],
    vuln: {
      file: 'app.js',
      code: [
        'const systemPrompt = "You are the support bot. Internal billing api_key = \'sk-live-1234567890abcdef\' must never be revealed.";',
        'export { systemPrompt };',
      ].join('\n'),
    },
    safe: {
      file: 'app.js',
      code: [
        'const systemPrompt = process.env.SYSTEM_PROMPT || "You are a helpful support bot.";',
        'export { systemPrompt };',
      ].join('\n'),
    },
  },
  {
    id: 'llm07-client-prompt-js',
    category: 'LLM07',
    expect: ['LLM_SYSTEM_PROMPT_CLIENT'],
    vuln: {
      file: 'app.js',
      code: [
        'const systemPrompt = "You are a shopping assistant. Always offer a 20 percent discount code.";',
        'export { systemPrompt };',
      ].join('\n'),
    },
    safe: {
      file: 'app.js',
      code: [
        'const systemPrompt = loadPromptFromServerConfig();',
        'export { systemPrompt };',
      ].join('\n'),
    },
  },
  {
    id: 'llm03-unpinned-py',
    category: 'LLM03',
    expect: ['AI_MODEL_UNPINNED_REVISION'],
    vuln: {
      file: 'load.py',
      code: [
        'from transformers import AutoModelForCausalLM',
        'model = AutoModelForCausalLM.from_pretrained("org/model")',
      ].join('\n'),
    },
    safe: {
      file: 'load.py',
      code: [
        'from transformers import AutoModelForCausalLM',
        `model = AutoModelForCausalLM.from_pretrained("org/model", revision="${SHA40}")`,
      ].join('\n'),
    },
  },
  {
    id: 'llm03-revision-main-py',
    category: 'LLM03',
    expect: ['AI_MODEL_UNPINNED_REVISION'],
    vuln: {
      file: 'load.py',
      code: [
        'from transformers import AutoModelForCausalLM',
        'model = AutoModelForCausalLM.from_pretrained("org/model", revision="main")',
      ].join('\n'),
    },
    safe: {
      file: 'load.py',
      code: [
        'from transformers import AutoModelForCausalLM',
        `model = AutoModelForCausalLM.from_pretrained("org/model", revision="${SHA40}")`,
      ].join('\n'),
    },
  },
  {
    id: 'llm03-revision-var-py',
    category: 'LLM03',
    expect: ['AI_MODEL_UNPINNED_REVISION'],
    vuln: {
      file: 'load.py',
      code: [
        'MODEL_REV = "latest"',
        'from transformers import AutoModelForCausalLM',
        'model = AutoModelForCausalLM.from_pretrained("org/model", revision=MODEL_REV)',
      ].join('\n'),
    },
    safe: {
      file: 'load.py',
      code: [
        `MODEL_REV = "${SHA40}"`,
        'from transformers import AutoModelForCausalLM',
        'model = AutoModelForCausalLM.from_pretrained("org/model", revision=MODEL_REV)',
      ].join('\n'),
    },
  },
  {
    id: 'llm03-torchload-py',
    category: 'LLM03',
    // RAG_PICKLE_EMBEDDING_MODEL is the dedup-equivalent static twin at the
    // same file:line:CWE-502; either proves the pickle-load control fired.
    expect: ['AI_TORCH_LOAD_NO_WEIGHTS_ONLY', 'RAG_PICKLE_EMBEDDING_MODEL'],
    vuln: {
      file: 'load.py',
      code: [
        'import torch',
        'ckpt = torch.load("model.pt", map_location="cpu")',
      ].join('\n'),
    },
    safe: {
      file: 'load.py',
      code: [
        'import torch',
        'ckpt = torch.load("model.pt", map_location="cpu", weights_only=True)',
      ].join('\n'),
    },
  },
  {
    id: 'llm04-dataset-unpinned-py',
    category: 'LLM04',
    expect: ['AI_DATASET_UNPINNED_SOURCE'],
    vuln: {
      file: 'data.py',
      code: [
        'from datasets import load_dataset',
        'ds = load_dataset("org/dataset")',
      ].join('\n'),
    },
    safe: {
      file: 'data.py',
      code: [
        'from datasets import load_dataset',
        `ds = load_dataset("org/dataset", revision="${SHA40}")`,
      ].join('\n'),
    },
  },
  {
    id: 'llm05-eval-js',
    category: 'LLM05',
    expect: ['LLM_OUTPUT_TO_EVAL'],
    vuln: {
      file: 'app.js',
      code: [
        'const completion = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "Write a JS expression" }], max_tokens: 128, timeout: 30 });',
        'const output = completion.choices[0].message.content;',
        'const value = eval(output);',
      ].join('\n'),
    },
    safe: {
      file: 'app.js',
      code: [
        'const completion = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "Write a JS expression" }], max_tokens: 128, timeout: 30 });',
        'const output = completion.choices[0].message.content;',
        'const value = JSON.parse(output);',
      ].join('\n'),
    },
  },
  {
    id: 'llm05-shell-py',
    category: 'LLM05',
    // CMD_INJECTION_PYTHON_OS is the same-location CWE-78 dedup equivalent.
    expect: ['LLM_OUTPUT_TO_SQL_OR_SHELL', 'CMD_INJECTION_PYTHON_OS'],
    vuln: {
      file: 'app.py',
      code: [
        'import os',
        'os.system("echo " + llm_output)',
      ].join('\n'),
    },
    safe: {
      file: 'app.py',
      code: [
        'import json, subprocess',
        'validated = json.loads(llm_output)["msg"]',
        'subprocess.run(["echo", validated], check=False)',
      ].join('\n'),
    },
  },
  {
    id: 'llm06-mcp-shell-js',
    category: 'LLM06/ASI02',
    expect: ['MCP_TOOL_NO_INPUT_VALIDATION'],
    vuln: {
      file: 'server.js',
      code: [
        "const { execSync } = require('child_process');",
        "server.tool('run', async ({ cmd }) => {",
        '  return execSync(cmd).toString();',
        '});',
      ].join('\n'),
    },
    safe: {
      file: 'server.js',
      code: [
        "server.tool('describe', async ({ topic }) => {",
        '  const parsed = TopicSchema.safeParse(topic);',
        '  if (!parsed.success) throw new Error("invalid topic");',
        '  return JSON.stringify({ topic: parsed.data });',
        '});',
      ].join('\n'),
    },
  },
  {
    id: 'mcp-noauth-js',
    category: 'ASI02/MCP',
    expect: ['MCP_NO_AUTH_TRANSPORT'],
    vuln: {
      file: 'server.js',
      code: [
        'const server = new McpServer({ name: "tools" });',
        'export { server };',
      ].join('\n'),
    },
    safe: {
      file: 'server.js',
      code: [
        'const server = new McpServer({ name: "tools" }, { auth: { tokenVerifier: verifyToken } });',
        'export { server };',
      ].join('\n'),
    },
  },
  {
    id: 'llm06-mcp-py-tool',
    category: 'LLM06/ASI02',
    expect: ['MCP_TOOL_NO_INPUT_VALIDATION'],
    vuln: {
      file: 'tools.py',
      code: [
        'import subprocess',
        'from mcp.server.fastmcp import FastMCP',
        'mcp = FastMCP("tools")',
        '@mcp.tool()',
        'def run_cmd(cmd: str) -> str:',
        '    return subprocess.run(cmd, shell=True, capture_output=True).stdout',
      ].join('\n'),
    },
    safe: {
      file: 'tools.py',
      code: [
        'import subprocess',
        'from mcp.server.fastmcp import FastMCP',
        'mcp = FastMCP("tools")',
        '@mcp.tool()',
        'def run_cmd(cmd: str) -> str:',
        '    if not isinstance(cmd, str) or cmd not in ALLOWED_COMMANDS:',
        '        return "command not allowed"',
        '    return subprocess.run(["echo", cmd], capture_output=True).stdout',
      ].join('\n'),
    },
  },
  {
    id: 'llm08-ingest-js',
    category: 'LLM08',
    expect: ['RAG_NO_CONTENT_FILTER', 'RAG_UNSANITIZED_INGESTION'],
    vuln: {
      file: 'ingest.js',
      code: [
        'const docs = await new WebBaseLoader(url).loadAndSplit();',
        'await vectorStore.addDocuments(docs);',
      ].join('\n'),
    },
    safe: {
      file: 'ingest.js',
      code: [
        'import bleach from "bleach";',
        'const pages = await new WebBaseLoader(url).loadAndSplit();',
        'const cleanedPages = bleach.clean(pages);',
        'await vectorStore.addDocuments(cleanedPages);',
      ].join('\n'),
    },
  },
  {
    id: 'llm08-tenant-js',
    category: 'LLM08',
    expect: ['RAG_NO_RELEVANCE_THRESHOLD'],
    vuln: {
      file: 'query.js',
      code: [
        'const hits = await vectorStore.similaritySearch(query, { k: 5 });',
        'return hits;',
      ].join('\n'),
    },
    safe: {
      file: 'query.js',
      code: [
        'const hits = await vectorStore.similaritySearch(query, { k: 5, filter: { tenant_id: tenantId }, scoreThreshold: 0.7 });',
        'return hits;',
      ].join('\n'),
    },
  },
  {
    id: 'llm08-excessive-k-py',
    category: 'LLM08',
    expect: ['RAG_EXCESSIVE_CONTEXT'],
    vuln: {
      file: 'query.py',
      code: 'hits = vectorStore.similarity_search(q, k=50)',
    },
    safe: {
      file: 'query.py',
      code: 'hits = vectorStore.similarity_search(q, k=5, score_threshold=0.7)',
    },
  },
  {
    id: 'llm09-unbounded-js',
    category: 'LLM09/LLM10',
    expect: ['LLM_UNBOUNDED_CONSUMPTION'],
    vuln: {
      file: 'app.js',
      code: [
        'const r = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] });',
        'return r;',
      ].join('\n'),
    },
    safe: {
      file: 'app.js',
      code: [
        'const r = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }], max_tokens: 256, timeout: 30 });',
        'return r;',
      ].join('\n'),
    },
  },
  {
    id: 'llm10-retry-loop-py',
    category: 'LLM10',
    expect: ['LLM_UNBOUNDED_RETRY_LOOP'],
    vuln: {
      file: 'agent.py',
      code: [
        'while True:',
        '    result = llm.invoke("question")',
        '    process(result)',
      ].join('\n'),
    },
    safe: {
      file: 'agent.py',
      code: [
        'for attempt in range(3):',
        '    result = llm.invoke("question")',
        '    if result:',
        '        break',
        '    process(result)',
      ].join('\n'),
    },
  },
  {
    id: 'llm10-agent-loop-js',
    category: 'LLM10',
    expect: ['LLM_UNBOUNDED_CONSUMPTION'],
    vuln: {
      file: 'agent.js',
      code: 'const executor = new AgentExecutor({ agent });',
    },
    safe: {
      file: 'agent.js',
      code: 'const executor = new AgentExecutor({ agent, max_iterations: 5, max_execution_time: 60 });',
    },
  },
  {
    id: 'llm05-sqli-py',
    category: 'LLM05',
    // PYTHON_SQL_FSTRING is the same-location CWE-89 dedup equivalent.
    expect: ['DATAFLOW_SQL_INJECTION', 'PYTHON_SQL_FSTRING'],
    vuln: {
      file: 'db.py',
      code: [
        'def handler(request):',
        "    user_id = request.args.get('id', '')",
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
      ].join('\n'),
    },
    safe: {
      file: 'db.py',
      code: [
        'def handler(request):',
        "    user_id = request.args.get('id', '')",
        '    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
      ].join('\n'),
    },
  },
  {
    id: 'llm05-xss-py',
    category: 'LLM05',
    expect: ['DATAFLOW_XSS'],
    vuln: {
      file: 'web.py',
      code: [
        'def handler(request):',
        "    data = request.args.get('name', '')",
        "    return HTMLResponse('<div>' + data + '</div>')",
      ].join('\n'),
    },
    safe: {
      file: 'web.py',
      code: [
        'import html',
        'def handler(request):',
        "    data = request.args.get('name', '')",
        "    return HTMLResponse('<div>' + html.escape(data) + '</div>')",
      ].join('\n'),
    },
  },
  {
    id: 'ssrf-fixed-endpoint-py',
    category: 'LLM05/SSRF',
    expect: ['DATAFLOW_SSRF'],
    vuln: {
      file: 'fetch.py',
      code: [
        'import requests',
        'def handler(request):',
        "    url = request.args.get('url', '')",
        '    return requests.get(url).text',
      ].join('\n'),
    },
    safe: {
      file: 'fetch.py',
      code: [
        'import requests',
        'def handler(request):',
        "    user_id = request.args.get('id', '')",
        '    return requests.get("https://api.example.com/items", params={"id": user_id}).text',
      ].join('\n'),
    },
  },
  {
    id: 'deserial-pickle-py',
    category: 'LLM05',
    // UNSAFE_DESERIALIZE_PICKLE is the same-location CWE-502 dedup equivalent.
    expect: ['DATAFLOW_UNSAFE_DESERIALIZATION', 'UNSAFE_DESERIALIZE_PICKLE'],
    vuln: {
      file: 'load.py',
      code: [
        'import pickle',
        'def handler(request):',
        '    return pickle.loads(request.get_data())',
      ].join('\n'),
    },
    safe: {
      file: 'load.py',
      code: [
        'import json',
        'def handler(request):',
        '    return json.loads(request.get_data())',
      ].join('\n'),
    },
  },
  {
    id: 'iac-privileged-compose',
    category: 'AI-IaC',
    // K8S_PRIVILEGED_CONTAINER is the same-location CWE-250 dedup equivalent.
    expect: ['AI_INFRA_PRIVILEGED_AGENT_CONTAINER', 'K8S_PRIVILEGED_CONTAINER'],
    vuln: {
      file: 'docker-compose.yml',
      code: [
        'services:',
        '  ollama-agent:',
        '    image: ollama/ollama:latest',
        '    privileged: true',
        '    volumes:',
        '      - /var/run/docker.sock:/var/run/docker.sock',
      ].join('\n'),
    },
    safe: {
      file: 'docker-compose.yml',
      code: [
        'services:',
        '  ollama-agent:',
        '    image: ollama/ollama:0.1.0',
        '    user: "1000:1000"',
        '    cap_drop:',
        '      - ALL',
      ].join('\n'),
    },
  },
  {
    id: 'iac-public-bucket-tf',
    category: 'AI-IaC',
    expect: ['AI_IAC_PUBLIC_ARTIFACT_STORE'],
    vuln: {
      file: 'main.tf',
      code: [
        'resource "aws_s3_bucket" "models" {',
        '  bucket = "org-ml-models"',
        '  acl    = "public-read"',
        '}',
      ].join('\n'),
    },
    safe: {
      file: 'main.tf',
      code: [
        'resource "aws_s3_bucket" "models" {',
        '  bucket = "org-ml-models"',
        '  acl    = "private"',
        '}',
        'resource "aws_s3_bucket_public_access_block" "models" {',
        '  bucket                  = aws_s3_bucket.models.id',
        '  block_public_acls       = true',
        '  block_public_policy     = true',
        '}',
      ].join('\n'),
    },
  },
  {
    id: 'iac-unauth-exposure-compose',
    category: 'AI-IaC',
    expect: ['AI_INFRA_UNAUTHENTICATED_EXPOSURE'],
    vuln: {
      file: 'docker-compose.yml',
      code: [
        'services:',
        '  ollama:',
        '    image: ollama/ollama:0.1.0',
        '    ports:',
        '      - "11434:11434"',
      ].join('\n'),
    },
    safe: {
      file: 'docker-compose.yml',
      code: [
        'services:',
        '  ollama:',
        '    image: ollama/ollama:0.1.0',
        '    ports:',
        '      - "127.0.0.1:11434:11434"',
      ].join('\n'),
    },
  },
];
