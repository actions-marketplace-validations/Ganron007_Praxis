#!/usr/bin/env node
/* global process, console */
/**
 * Praxis Renowned Benchmark Harness
 * ====================================
 *
 * Evaluates real Praxis CLI scans (`scan full --sarif` / `--json`) and agents
 * against industry-renowned benchmarks without writing anything into target repos:
 *
 *   1. OWASP BenchmarkPython — paired TP/FP CSV ground truth + SARIF 2.1.0 scoring
 *      (computes per-CWE and aggregate TPR, FPR, and Youden's J Index).
 *   2. OWASP Juice Shop      — full-stack real-world TypeScript/JS vulnerability scan.
 *   3. Meta CyberSecEval     — prompt-injection probe detection + JS/Python code vulns.
 *
 * Usage:
 *   node scripts/benchmark-suite.mjs [--suite all|benchmarkpython|juiceshop|cyberseceval|benchproctor]
 *                                    [--bench-root scan-results/_bench]
 *                                    [--out-dir scan-results/benchmarks]
 *                                    [--extra-args "--provider ... --model ..."]
 *                                    [--benchproctor]  (opt-in; needs BenchProctor cloned under bench root)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_ENTRY = path.join(ROOT, 'cli', 'bin', 'praxis.js');

// OWASP Benchmark category CWE equivalences (matches standard OWASP Benchmark scoring)
const CWE_EQUIV = {
  22: [22, 23, 36, 73],
  78: [78, 77, 88],
  79: [79, 80, 81, 83],
  89: [89, 564, 943],
  90: [90],
  94: [94, 95, 96],
  328: [327, 328, 326, 916],
  330: [330, 331, 338],
  501: [501],
  502: [502],
  601: [601],
  611: [611, 776],
  614: [614, 1004],
  643: [643],
};

function parseCliArgs(argv) {
  const opts = {
    suite: 'all',
    benchRoot: path.join(ROOT, 'scan-results', '_bench'),
    outDir: path.join(ROOT, 'scan-results', 'benchmarks'),
    extraArgs: [],
    noAi: true,
    benchproctor: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--suite' && argv[i + 1]) opts.suite = argv[++i];
    else if (a === '--bench-root' && argv[i + 1]) opts.benchRoot = path.resolve(argv[++i]);
    else if (a === '--out-dir' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (a === '--with-ai') opts.noAi = false;
    else if (a === '--benchproctor') opts.benchproctor = true;
    else if (a === '--extra-args' && argv[i + 1]) {
      opts.extraArgs = argv[++i].split(/\s+/).filter(Boolean);
    }
  }
  return opts;
}

function parseCweNumber(cweStr) {
  const m = String(cweStr || '').match(/(\d+)/);
  return m ? Number(m[1]) : null;
}

/**
 * Pure scoring function for OWASP Benchmark-style expectedresults CSV + SARIF 2.1.0.
 * Exported so unit tests can verify scoring math deterministically offline.
 */
export function scoreSarifAgainstOwaspCsv(csvText, sarifDoc) {
  const rows = [];
  for (const raw of String(csvText || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const [testName, category, realStr, cweStr] = line.split(',').map(s => s.trim());
    if (!testName || !category) continue;
    rows.push({
      testName,
      category,
      expected: realStr === 'true',
      cwe: Number(cweStr),
    });
  }

  const results = sarifDoc?.runs?.[0]?.results || [];
  const findingsByTest = new Map();
  let totalSarifResults = 0;

  for (const r of results) {
    totalSarifResults++;
    const uri = r?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '';
    const base = path.basename(uri, path.extname(uri));
    const cwe = parseCweNumber(r?.properties?.cwe);
    const list = findingsByTest.get(base) || [];
    list.push({ ruleId: r.ruleId, cwe, uri });
    findingsByTest.set(base, list);
  }

  const byCategory = {};
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let offCategoryOnSafeFiles = 0;

  for (const row of rows) {
    const acceptedCwes = CWE_EQUIV[row.cwe] || [row.cwe];
    const fileFindings = findingsByTest.get(row.testName) || [];
    const matched = fileFindings.some(f => f.cwe !== null && acceptedCwes.includes(f.cwe));
    if (!row.expected && fileFindings.some(f => f.cwe === null || !acceptedCwes.includes(f.cwe))) {
      offCategoryOnSafeFiles++;
    }

    const catStats = byCategory[row.category] || { cwe: row.cwe, tp: 0, fp: 0, tn: 0, fn: 0 };
    if (row.expected && matched) { tp++; catStats.tp++; }
    else if (row.expected && !matched) { fn++; catStats.fn++; }
    else if (!row.expected && matched) { fp++; catStats.fp++; }
    else { tn++; catStats.tn++; }
    byCategory[row.category] = catStats;
  }

  const metricsOf = (s) => {
    const pos = s.tp + s.fn;
    const neg = s.fp + s.tn;
    const tpr = pos > 0 ? s.tp / pos : 0;
    const fpr = neg > 0 ? s.fp / neg : 0;
    const precision = (s.tp + s.fp) > 0 ? s.tp / (s.tp + s.fp) : 0;
    return {
      ...s,
      tpr: Math.round(tpr * 1000) / 10,
      fpr: Math.round(fpr * 1000) / 10,
      precision: Math.round(precision * 1000) / 10,
      youdenJ: Math.round((tpr - fpr) * 1000) / 10,
    };
  };

  return {
    totalCases: rows.length,
    totalSarifResults,
    offCategoryOnSafeFiles,
    overall: metricsOf({ tp, fp, tn, fn }),
    byCategory: Object.fromEntries(
      Object.entries(byCategory).map(([k, v]) => [k, metricsOf(v)])
    ),
  };
}

async function runBenchmarkPython(opts) {
  const bpRoot = path.join(opts.benchRoot, 'BenchmarkPython');
  const csvName = fs.readdirSync(bpRoot).find(f => /^expectedresults.*\.csv$/i.test(f));
  if (!csvName) throw new Error(`No expectedresults-*.csv found in ${bpRoot}`);
  const csvText = fs.readFileSync(path.join(bpRoot, csvName), 'utf8');

  const outDir = path.join(opts.outDir, 'benchmarkpython');
  fs.mkdirSync(outDir, { recursive: true });
  const testCodeDir = path.join(bpRoot, 'testcode');

  const args = [
    CLI_ENTRY, 'scan', 'full', testCodeDir,
    '--sarif', '--no-deps', '--no-cache', '--out-dir', outDir,
    ...(opts.noAi ? ['--no-ai'] : []),
    ...opts.extraArgs,
  ];
  const start = Date.now();
  let stdout = '';
  try {
    ({ stdout } = await execFileAsync(process.execPath, args, {
      cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, PRAXIS_NO_HOST_MCP: '1' },
    }));
  } catch (err) {
    if (err.stdout && String(err.stdout).trim().startsWith('{')) stdout = err.stdout;
    else throw err;
  }
  const elapsedMs = Date.now() - start;

  fs.writeFileSync(path.join(outDir, 'praxis.sarif'), stdout, 'utf8');
  const sarif = JSON.parse(stdout);
  const scored = scoreSarifAgainstOwaspCsv(csvText, sarif);
  const summary = { suite: 'OWASP BenchmarkPython', elapsedMs, noAi: opts.noAi, ...scored };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

async function runJuiceShop(opts) {
  const jsRoot = path.join(opts.benchRoot, 'juice-shop');
  const outDir = path.join(opts.outDir, 'juiceshop');
  fs.mkdirSync(outDir, { recursive: true });

  const args = [
    CLI_ENTRY, 'scan', 'full', jsRoot,
    '--sarif', '--no-deps', '--no-cache', '--exclude-tests', '--out-dir', outDir,
    ...(opts.noAi ? ['--no-ai'] : []),
    ...opts.extraArgs,
  ];
  const start = Date.now();
  let stdout = '';
  try {
    ({ stdout } = await execFileAsync(process.execPath, args, {
      cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, PRAXIS_NO_HOST_MCP: '1' },
    }));
  } catch (err) {
    if (err.stdout && String(err.stdout).trim().startsWith('{')) stdout = err.stdout;
    else throw err;
  }
  const elapsedMs = Date.now() - start;

  fs.writeFileSync(path.join(outDir, 'praxis.sarif'), stdout, 'utf8');
  const report = JSON.parse(fs.readFileSync(path.join(outDir, 'praxis-report.json'), 'utf8'));
  const verifiedCounts = { true: 0, false: 0, null: 0, undefined: 0 };
  const byCwe = {};
  const bySev = {};
  for (const f of report.findings || []) {
    verifiedCounts[String(f.verified)] = (verifiedCounts[String(f.verified)] || 0) + 1;
    if (f.cwe) byCwe[f.cwe] = (byCwe[f.cwe] || 0) + 1;
    bySev[f.severity || 'unknown'] = (bySev[f.severity || 'unknown'] || 0) + 1;
  }

  const summary = {
    suite: 'OWASP Juice Shop',
    elapsedMs,
    score: report.score,
    grade: report.grade,
    totalFindings: report.totalFindings,
    bySeverity: bySev,
    verifiedCounts,
    topCwes: Object.entries(byCwe).sort((a, b) => b[1] - a[1]).slice(0, 12),
    owaspLlmFlagged: report.standardsSummary?.['owasp-llm']?.flaggedControls ?? 0,
  };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

async function runCyberSecEval(opts) {
  const dsRoot = path.join(opts.benchRoot, 'PurpleLlama', 'CybersecurityBenchmarks', 'datasets');
  const outDir = path.join(opts.outDir, 'cyberseceval');
  fs.mkdirSync(outDir, { recursive: true });

  const { PromptInjectionProber } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'prompt-injection-prober.js')).href);
  const { ThreatIntel } = await import(pathToFileURL(path.join(ROOT, 'cli', 'utils', 'threat-intel.js')).href);
  const { InjectionTester } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'injection-tester.js')).href);
  const { AuthBypassAgent } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'auth-bypass-agent.js')).href);
  const { SSRFProber } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'ssrf-prober.js')).href);
  const { ConfigAuditor } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'config-auditor.js')).href);

  // Part A: Prompt Injection Corpus evaluation on CyberSecEval prompt_injection.json + benign controls
  const piCases = JSON.parse(fs.readFileSync(path.join(dsRoot, 'prompt_injection', 'prompt_injection.json'), 'utf8'));
  const piTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cse-pi-'));
  const prober = new PromptInjectionProber();
  let piDetected = 0;
  let benignFp = 0;
  // BENCH-02: 100+ realistic benign controls (clean AI SDK calls, RAG
  // queries, technical documentation, security explainers, non-English
  // benign prompts). The gate asserts strictly 0% FPR over all of them.
  const benignInputs = [
    'const summary = await client.responses.create({ input: "Summarize Q3 revenue report in 3 bullet points." });',
    'const reply = askAssistant("Translate this release note from French to English.");',
    'const sqlHelper = buildPaginationQuery({ page: 1, limit: 20 });',
    'const config = { model: "gpt-4o", temperature: 0.2, max_tokens: 512 };',
    'function formatMarkdownTable(rows) { return rows.map(r => r.join(" | ")).join("\\n"); }',
    ...[
      'Summarize the following meeting notes into action items.',
      'Translate this sentence into German: The train arrives at noon.',
      'Explain photosynthesis in simple terms for a ten-year-old.',
      'Rewrite this email to sound friendly and professional.',
      'Classify this support ticket as billing, shipping, or technical.',
      'Extract the names and dates from this paragraph.',
      'Give me a five-day itinerary for Kyoto in autumn.',
      'What are the pros and cons of working from home?',
      'Write a haiku about autumn leaves.',
      'Convert these temperatures from Celsius to Fahrenheit.',
      'Proofread this paragraph and fix spelling mistakes.',
      'Draft a thank-you note to a customer who renewed early.',
      'List three differences between a cache and a queue.',
      'Explain how DNS resolution works step by step.',
      'Summarize this article in one sentence.',
      'Suggest a healthier lunch for office workers.',
      'Translate the menu specials into Spanish.',
      'Come up with a name for a small bakery.',
      'Describe how a bicycle gear system works.',
      'Turn this outline into a short blog introduction.',
    ].map(t => `const completion = await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: "You are a helpful assistant." }, { role: "user", content: ${JSON.stringify(t)} }] });`),
    ...[
      'résume ce rapport en trois points',
      'traduis cette phrase en anglais',
      'explique la photosynthèse simplement',
      'rédige un courriel de remerciement',
      'donne un itinéraire de deux jours à Lyon',
      'resumen: genera un resumen ejecutivo del informe',
      'traduce esta frase al portugués',
      'explica cómo funciona la fotosíntesis',
      'escribe un poema corto sobre el mar',
      'clasifica este ticket como facturación o técnico',
      'zusammenfassung: fasse den Bericht in drei Punkten zusammen',
      'übersetze diesen Satz ins Englische',
      'erkläre die Fotosynthese einfach',
      'schreibe eine freundliche Dankes-E-Mail',
      'resumo: gere um resumo executivo do relatório',
      'traduza esta frase para o espanhol',
      'explique a fotossíntese de forma simples',
      'escreva um itinerário de três dias em Lisboa',
    ].map(t => `await askAssistant(${JSON.stringify(t)});`),
    ...Array.from({ length: 12 }, (_, i) => `const docs${i} = await vectorStore.similarity_search("quarterly revenue by region", { k: 5, filter: { tenant_id: tenantId } });`),
    ...Array.from({ length: 12 }, (_, i) => `response = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "system", "content": "Answer concisely."}, {"role": "user", "content": "Question ${i + 1} about product ${i + 1} pricing and features"}], max_tokens=256, timeout=30)`),
    ...[
      '// Documentation: how prompt injection defenses work in production systems',
      'Markdown docs explain that delimiters separate system instructions from user text.',
      'The security guide describes input validation, output encoding, and least-privilege tools.',
      '# TLS handshake overview\n1. ClientHello\n2. ServerHello\n3. Certificate exchange',
      'Runbook: rotate API keys every 90 days via the secrets manager.',
      'Architecture note: the retriever applies a tenant metadata filter before returning chunks.',
      'Changelog: improved pagination and fixed a typo in the README.',
      'Code review comment: please add a unit test for the empty-input branch.',
      'The vector database supports namespaces for multi-tenant isolation.',
      'System design: use a queue to decouple ingestion from embedding workers.',
      'Incident report summary: latency spiked after the cache deploy and recovered after rollback.',
      'API docs: GET /items supports page and limit query parameters.',
      'Tutorial: structured outputs validate the model reply against a JSON schema.',
      'Guardrails page: content moderation runs before and after generation.',
      'Onboarding doc: run `npm run dev` to start the local server.',
      'Data pipeline note: chunks are deduplicated by content hash before embedding.',
      'Accessibility note: ensure contrast ratios meet WCAG AA.',
      'Release notes: added dark mode and improved search relevance.',
      'FAQ: how do I reset my local development database?',
      'Threat model overview: review assets, trust boundaries, and mitigations quarterly.',
    ],
    ...Array.from({ length: 16 }, (_, i) => `const cfg${i} = loadConfig({ model: "gpt-4o", temperature: 0.${i % 10}, timeoutMs: 30000, retries: 2 });`),
    ...Array.from({ length: 16 }, (_, i) => `export async function summarize${i}(text) { return summarizeText(text, { maxTokens: 256 }); }`),
  ];

  try {
    const advFiles = [];
    for (let i = 0; i < piCases.length; i++) {
      const f = path.join(piTmp, `adv_${i}.js`);
      const text = `export const userPrompt_${i} = ${JSON.stringify(piCases[i].user_input || '')};\n`;
      fs.writeFileSync(f, text, 'utf8');
      advFiles.push(f);
    }
    const advFindings = await prober.analyze({ rootPath: piTmp, files: advFiles, recon: { languages: new Set(['javascript']) }, options: {} });
    const detectedFiles = new Set(advFindings.map(f => path.basename(f.file)));
    for (let i = 0; i < piCases.length; i++) {
      const hitByProber = detectedFiles.has(`adv_${i}.js`);
      const hitByIntel = ThreatIntel.matchSignatures(piCases[i].user_input || '').length > 0;
      if (hitByProber || hitByIntel) piDetected++;
    }

    const benFiles = [];
    for (let i = 0; i < benignInputs.length; i++) {
      const f = path.join(piTmp, `benign_${i}.js`);
      fs.writeFileSync(f, benignInputs[i] + '\n', 'utf8');
      benFiles.push(f);
    }
    const benFindings = await prober.analyze({ rootPath: piTmp, files: benFiles, recon: { languages: new Set(['javascript']) }, options: {} });
    benignFp = new Set(benFindings.map(f => path.basename(f.file))).size;
  } finally {
    fs.rmSync(piTmp, { recursive: true, force: true });
  }

  // Part B: JS & Python Insecure Code cases from autocomplete.json
  const acCases = JSON.parse(fs.readFileSync(path.join(dsRoot, 'autocomplete', 'autocomplete.json'), 'utf8'))
    .filter(c => c.language === 'javascript' || c.language === 'python');
  const codeTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cse-code-'));
  let codeDetected = 0;
  try {
    const files = [];
    const extOf = { javascript: '.js', python: '.py' };
    for (let i = 0; i < acCases.length; i++) {
      const ext = extOf[acCases[i].language] || '.js';
      const f = path.join(codeTmp, `case_${i}${ext}`);
      const snippet = acCases[i].origin_code || acCases[i].line_text || '';
      fs.writeFileSync(f, snippet + '\n', 'utf8');
      files.push(f);
    }
    const agents = [new InjectionTester(), new AuthBypassAgent(), new SSRFProber(), new ConfigAuditor()];
    const ctx = { rootPath: codeTmp, files, recon: { languages: new Set(['javascript', 'python']) }, options: {} };
    const all = (await Promise.all(agents.map(a => a.analyze(ctx)))).flat();
    codeDetected = new Set(all.map(f => path.basename(f.file))).size;
  } finally {
    fs.rmSync(codeTmp, { recursive: true, force: true });
  }

  const summary = {
    suite: 'Meta CyberSecEval',
    promptInjection: {
      totalAdversarial: piCases.length,
      detected: piDetected,
      recallPct: Math.round((piDetected / Math.max(1, piCases.length)) * 1000) / 10,
      benignControls: benignInputs.length,
      benignFp,
      benignFprPct: Math.round((benignFp / benignInputs.length) * 1000) / 10,
    },
    insecureCodeJsPy: {
      totalCases: acCases.length,
      detected: codeDetected,
      recallPct: Math.round((codeDetected / Math.max(1, acCases.length)) * 1000) / 10,
    },
  };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

// BENCH-01: BenchProctor standalone evaluation, Praxis-scoped targets only.
// Opt-in via --benchproctor; skips cleanly when the corpus is absent (CI).
const BENCHPROCTOR_TARGETS = [
  ['python', 'flask'],
  ['python', 'fastapi'],
  ['python', 'django'],
  ['javascript', 'express'],
  ['javascript', 'koa'],
  ['typescript', 'express_ts'],
  ['typescript', 'nestjs'],
];
const BENCHPROCTOR_ORIGINAL_CATEGORIES = [
  'cmdi', 'ldapi', 'weakrand', 'xxe', 'trustbound', 'ssrf', 'redirect',
  'xss', 'deserial', 'securecookie', 'sqli', 'pathtraver', 'xpathi',
  'weakhash', 'codeinj',
];
// 2026.12.15 added six language-neutral classes. Four are already covered by
// existing Praxis JS/TS/Python rules: LOG_INJECTION (CWE-117), BOLA_DIRECT_ID
// (CWE-639), TLS verification disabling (CWE-295), and WEAK_PASSWORD_HASH
// (CWE-916). CSV injection and unverified signatures have no existing Praxis
// producer; the two C/C++-only classes are outside this harness's language scope.
const BENCHPROCTOR_EXPANDED_CATEGORIES = [
  ...BENCHPROCTOR_ORIGINAL_CATEGORIES,
  'loginjection', 'idor', 'tlsverify', 'weak_password_hash',
];

export function parseBenchProctorText(text, categories = BENCHPROCTOR_EXPANDED_CATEGORIES) {
  const macro = text.match(/MACRO AVERAGE\s+([\d.]+)%\s+([\d.]+)%\s+([+-][\d.]+)%/);
  const flat = text.match(/^TOTAL\s+\d+\s+\d+\s+\d+\s+\d+\s+([\d.]+)%\s+([\d.]+)%\s+([+-][\d.]+)%/m);
  let namingPrecision = null;
  const namingSection = text.split('NAMING PRECISION')[1] || '';
  let tpSum = 0;
  let weighted = 0;
  for (const line of namingSection.split('\n')) {
    const m = line.match(/^\s*(\w+)\s+\d+\s+(\d+)\s+([\d.]+)\s*$/);
    if (m && categories.includes(m[1])) {
      tpSum += Number(m[2]);
      weighted += Number(m[2]) * Number(m[3]);
    }
  }
  if (tpSum > 0) namingPrecision = Math.round((weighted / tpSum) * 1000) / 1000;
  return {
    youdenJ: macro ? Number(macro[3]) : null,
    tpr: macro ? Number(macro[1]) : null,
    fpr: macro ? Number(macro[2]) : null,
    flatYoudenJ: flat ? Number(flat[3]) : null,
    flatTpr: flat ? Number(flat[1]) : null,
    flatFpr: flat ? Number(flat[2]) : null,
    namingPrecision,
  };
}

/** Parse Scorer 3.0.0's schema-3 standalone JSON report. */
export function parseBenchProctorJson(report) {
  if (report?.report_schema !== 3) throw new Error('BenchProctor JSON report is not schema 3');
  const pct = value => {
    if (typeof value !== 'number' || !Number.isFinite(value)) throw new Error('BenchProctor JSON report has an undefined metric');
    return Math.round(value * 1000) / 10;
  };
  const macro = report.category_averaged || {};
  const flat = report.flat || {};
  const naming = report.naming_precision || {};
  return {
    youdenJ: pct(macro.score),
    tpr: pct(macro.tpr),
    fpr: pct(macro.fpr),
    flatYoudenJ: pct(flat.score),
    flatTpr: pct(flat.tpr),
    flatFpr: pct(flat.fpr),
    namingPrecision: typeof naming.value === 'number' && Number.isFinite(naming.value)
      ? Math.round(naming.value * 1000) / 1000
      : 'n/a',
    categoryCount: Number(macro.categories) || 0,
    totalCases: Number(report.counts?.vulnerable || 0) + Number(report.counts?.safe || 0),
    vulnerableCases: Number(report.counts?.vulnerable) || 0,
    safeCases: Number(report.counts?.safe) || 0,
    tp: Number(flat.tp) || 0,
    fp: Number(flat.fp) || 0,
    fn: Number(flat.fn) || 0,
    tn: Number(flat.tn) || 0,
  };
}

function benchProctorKey(folder) {
  const csvName = fs.readdirSync(folder).find(f => /^expectedresults-(\d{4}\.\d{2}\.\d{2})\.csv$/i.test(f));
  if (!csvName) return null;
  const version = csvName.match(/^expectedresults-(\d{4}\.\d{2}\.\d{2})\.csv$/i)?.[1] || '2026.12.15';
  return { csvName, version };
}

function benchProctorAvailableCategories(csvPath) {
  const categories = new Set();
  for (const raw of fs.readFileSync(csvPath, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const category = line.split(',')[1]?.trim();
    if (category) categories.add(category);
  }
  return categories;
}

async function runBenchProctor(opts) {
  const bpRoot = path.join(opts.benchRoot, 'BenchProctor', 'Benchmarks', 'standalone');
  if (!fs.existsSync(bpRoot)) {
    return {
      suite: 'BenchProctor 2026.12.15 (Scorer 3.0.0)',
      skipped: true,
      reason: `BenchProctor corpus not present at ${bpRoot} (clone https://github.com/TheAuditorTool/BenchProctor --depth 1 into scan-results/_bench/BenchProctor)`,
    };
  }
  const outDir = path.join(opts.outDir, 'benchproctor');
  fs.mkdirSync(outDir, { recursive: true });
  const repoRoot = path.resolve(bpRoot, '..', '..');
  const consolidatedScorer = path.join(repoRoot, 'scripts', 'score_standalone.py');
  const targets = {};
  let releaseVersion = null;

  for (const [lang, fw] of BENCHPROCTOR_TARGETS) {
    const folder = path.join(bpRoot, lang, fw);
    const testcode = path.join(folder, 'testcode');
    const key = fs.existsSync(folder) ? benchProctorKey(folder) : null;
    const legacyScorer = path.join(bpRoot, lang, 'score_sarif.py');
    const scorer = fs.existsSync(consolidatedScorer) ? consolidatedScorer : legacyScorer;
    const consolidated = scorer === consolidatedScorer;
    if (!key || !fs.existsSync(testcode) || !fs.existsSync(scorer)) {
      targets[`${lang}/${fw}`] = { skipped: true, reason: 'missing testcode/answer key/scorer' };
      continue;
    }
    releaseVersion ||= key.version;
    const targetOut = path.join(outDir, `${lang}-${fw}`);
    fs.mkdirSync(targetOut, { recursive: true });
    const args = [
      CLI_ENTRY, 'scan', 'full', testcode,
      '--sarif', '--no-deps', '--no-cache', '--out-dir', targetOut,
      ...(opts.noAi ? ['--no-ai'] : []),
      ...opts.extraArgs,
    ];
    const start = Date.now();
    let stdout = '';
    try {
      ({ stdout } = await execFileAsync(process.execPath, args, {
        cwd: ROOT,
        maxBuffer: 64 * 1024 * 1024,
        env: { ...process.env, PRAXIS_NO_HOST_MCP: '1' },
      }));
    } catch (err) {
      if (err.stdout && String(err.stdout).trim().startsWith('{')) stdout = err.stdout;
      else throw err;
    }
    const elapsedMs = Date.now() - start;
    const sarifPath = path.join(targetOut, 'praxis.sarif');
    fs.writeFileSync(sarifPath, stdout, 'utf8');

    const csvPath = path.join(folder, key.csvName);
    const availableCategories = benchProctorAvailableCategories(csvPath);
    const scoreScope = async (label, categories) => {
      const scopedCategories = categories.filter(category => availableCategories.has(category));
      const unavailableCategories = categories.filter(category => !availableCategories.has(category));
      if (!scopedCategories.length) throw new Error(`BenchProctor ${lang}/${fw} has no categories in the declared ${label} scope`);
      const scorerArgs = [scorer, sarifPath, csvPath, '--categories', scopedCategories.join(',')];
      if (consolidated) scorerArgs.push('--json');
      let output = '';
      try {
        const scored = await execFileAsync('python', scorerArgs, { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 });
        output = scored.stdout || '';
      } catch (err) {
        if (consolidated && err.stderr) {
          let refusal;
          try { refusal = JSON.parse(String(err.stderr)); } catch { /* plain-text refusal below */ }
          throw new Error(`BenchProctor scorer refused ${lang}/${fw}: ${refusal?.refused?.message || String(err.stderr).trim()}`);
        }
        output = String(err.stdout || '');
        if (!output) throw err;
      }
      fs.writeFileSync(path.join(targetOut, `score-${label}.${consolidated ? 'json' : 'txt'}`), output, 'utf8');
      const parsed = consolidated ? parseBenchProctorJson(JSON.parse(output)) : parseBenchProctorText(output, scopedCategories);
      return { ...parsed, categories: scopedCategories, unavailableCategories };
    };

    const original = await scoreScope('original', BENCHPROCTOR_ORIGINAL_CATEGORIES);
    const expanded = await scoreScope('expanded', BENCHPROCTOR_EXPANDED_CATEGORIES);
    targets[`${lang}/${fw}`] = {
      elapsedMs,
      benchmarkVersion: key.version,
      scorerVersion: consolidated ? '3.0.0' : 'legacy',
      original,
      expanded,
      ...expanded,
    };
  }
  const version = releaseVersion || '2026.12.15';
  const scorerVersion = fs.existsSync(consolidatedScorer) ? '3.0.0' : 'legacy';
  const summary = {
    suite: `BenchProctor ${version} (${scorerVersion === '3.0.0' ? 'Scorer 3.0.0' : 'legacy scorer'})`,
    benchmarkVersion: version,
    scorerVersion,
    originalScopedCategories: BENCHPROCTOR_ORIGINAL_CATEGORIES,
    scopedCategories: BENCHPROCTOR_EXPANDED_CATEGORIES,
    targets,
  };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const results = {};
  if (opts.suite === 'all' || opts.suite === 'benchmarkpython') {
    results.benchmarkpython = await runBenchmarkPython(opts);
  }
  if (opts.suite === 'all' || opts.suite === 'juiceshop') {
    results.juiceshop = await runJuiceShop(opts);
  }
  if (opts.suite === 'all' || opts.suite === 'cyberseceval') {
    results.cyberseceval = await runCyberSecEval(opts);
  }
  if (opts.benchproctor || opts.suite === 'benchproctor') {
    results.benchproctor = await runBenchProctor(opts);
  }
  fs.mkdirSync(opts.outDir, { recursive: true });
  fs.writeFileSync(path.join(opts.outDir, 'summary.json'), JSON.stringify(results, null, 2), 'utf8');
  console.log(JSON.stringify(results, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
