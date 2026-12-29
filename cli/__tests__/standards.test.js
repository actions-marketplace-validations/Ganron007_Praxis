/**
 * Tests for the AI-security standards registry.
 *
 * Covers: registry shape, mapFinding semantics for each module,
 * aggregator summaries, and integration with ScoringEngine.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isAiContextFinding } from '../utils/standards/ai-context.js';

import {
  ALL_STANDARDS,
  listStandards,
  getStandard,
  mapFindingToStandards,
  getStandardsSummary,
  filterFindingsByStandard,
} from '../utils/standards/index.js';
import { ScoringEngine } from '../agents/scoring-engine.js';

test('ALL_STANDARDS contains expected modules', () => {
  const names = ALL_STANDARDS.map(s => s.name).sort();
  assert.deepEqual(names, [
    'avid',
    'eu-ai-act',
    'google-saif',
    'iso-42001',
    'mitre-atlas',
    'nist-ai-600-1',
    'owasp-llm',
    'owasp-ml',
  ]);
});

test('every standard exports required fields', () => {
  for (const s of ALL_STANDARDS) {
    assert.equal(typeof s.name, 'string', `${s.name}: name`);
    assert.equal(typeof s.version, 'string', `${s.name}: version`);
    assert.equal(typeof s.title, 'string', `${s.name}: title`);
    assert.equal(typeof s.description, 'string', `${s.name}: description`);
    assert.equal(typeof s.url, 'string', `${s.name}: url`);
    assert.ok(Array.isArray(s.controls) && s.controls.length > 0, `${s.name}: controls`);
    assert.equal(typeof s.mapFinding, 'function', `${s.name}: mapFinding`);
    for (const c of s.controls) {
      assert.equal(typeof c.id, 'string', `${s.name}: control.id`);
      assert.equal(typeof c.title, 'string', `${s.name}: control.title`);
    }
  }
});

test('listStandards returns metadata only (no mapFinding fn)', () => {
  const list = listStandards();
  assert.equal(list.length, ALL_STANDARDS.length);
  for (const item of list) {
    assert.ok(item.name);
    assert.ok(item.controlCount > 0);
    assert.equal(typeof item.mapFinding, 'undefined');
  }
});

test('getStandard returns module by name, null for unknown', () => {
  assert.equal(getStandard('owasp-llm').name, 'owasp-llm');
  assert.equal(getStandard('does-not-exist'), null);
});

test('mapFindingToStandards: prompt-injection finding hits LLM01 + ATLAS T0051', () => {
  const finding = {
    category: 'llm',
    rule: 'prompt-injection-direct',
    title: 'Direct prompt injection via user input',
    severity: 'high',
    cwe: null,
    owasp: 'ASI01',
  };
  const tagged = mapFindingToStandards(finding);
  assert.ok(tagged['owasp-llm'].includes('LLM01'));
  assert.ok(tagged['mitre-atlas'].includes('AML.T0051'));
  assert.ok(tagged['nist-ai-600-1'].includes('MP-5.1-GAI'));
});

test('mapFindingToStandards: secret in source maps to disclosure controls only with AI context (ALIGN-02)', () => {
  // Generic cloud key in a plain web app: a secrets finding, not AI disclosure.
  const generic = {
    category: 'secrets',
    rule: 'aws-access-key',
    title: 'AWS access key in source',
    file: 'src/orders.js',
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: null,
  };
  const genericTagged = mapFindingToStandards(generic);
  assert.ok(!(genericTagged['owasp-llm'] || []).includes('LLM02'), 'generic secret must not inflate LLM02');
  assert.ok(!(genericTagged['mitre-atlas'] || []).includes('AML.T0057'));
  assert.ok(!(genericTagged['avid'] || []).includes('S0301'));
  assert.ok(!(genericTagged['iso-42001'] || []).includes('A.6.2.6'));
  assert.ok(!(genericTagged['nist-ai-600-1'] || []).includes('MG-2.2-GAI'));

  // The same class of secret inside an LLM service IS an AI disclosure risk.
  const aiSecret = {
    category: 'secrets',
    rule: 'openai-api-key',
    title: 'OpenAI API key exposed in LLM chat service',
    file: 'src/llm/chat.js',
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: null,
  };
  const tagged = mapFindingToStandards(aiSecret);
  assert.ok(tagged['owasp-llm'].includes('LLM02'));
  assert.ok(tagged['mitre-atlas'].includes('AML.T0057'));
  assert.ok(tagged['avid'].includes('S0301'));
  assert.ok(tagged['iso-42001'].includes('A.6.2.6'));
  assert.ok(tagged['nist-ai-600-1'].includes('MG-2.2-GAI'));
});

test('mapFindingToStandards: generic supply-chain finding WITHOUT AI context is not tagged as ML supply-chain (audit)', () => {
  // A compromised package in a plain non-AI web app must not inflate
  // LLM03 / AML.T0010 / ML06 — those controls are about ML supply chains.
  const generic = {
    category: 'supply-chain',
    rule: 'KNOWN_COMPROMISED_PACKAGE',
    title: 'Known-malicious npm package',
    file: 'package.json',
    severity: 'critical',
    cwe: null,
    owasp: null,
  };
  const taggedGeneric = mapFindingToStandards(generic);
  assert.ok(!taggedGeneric['owasp-llm']?.includes('LLM03'), 'generic deps finding must not tag LLM03');
  assert.ok(!taggedGeneric['mitre-atlas']?.includes('AML.T0010'), 'generic deps finding must not tag AML.T0010');
  assert.ok(!taggedGeneric['owasp-ml']?.includes('ML06'), 'generic deps finding must not tag ML06');

  // The same finding in an AI-context path still tags (ML supply chain).
  const aiContextual = { ...generic, file: 'services/llm-gateway/package.json' };
  const taggedAi = mapFindingToStandards(aiContextual);
  assert.ok(taggedAi['owasp-llm']?.includes('LLM03'));
  assert.ok(taggedAi['mitre-atlas']?.includes('AML.T0010'));
});

test('mapFindingToStandards: generic keyword triggers gated behind AI context (v2.0.1)', () => {
  const generic = {
    category: 'config', rule: 'NO_VERIFICATION', title: 'No verification step',
    file: 'src/app.js', severity: 'medium', cwe: null, owasp: null,
  };
  const tagged = mapFindingToStandards(generic);
  assert.ok(!tagged['iso-42001']?.includes('A.9.4'), 'generic verification finding must not tag ISO A.9.4');
  assert.ok(!tagged['iso-42001']?.includes('A.6.1.2'), 'generic permission finding must not tag ISO A.6.1.2');

  const tamperGeneric = { ...generic, rule: 'TAMPERED_IV', title: 'Tampered IV detected' };
  const taggedTamper = mapFindingToStandards(tamperGeneric);
  assert.ok(!taggedTamper['mitre-atlas']?.includes('AML.T0018'), 'generic tamper finding must not tag ATLAS T0018');

  const aiContextual = { ...generic, file: 'services/llm-gateway/verify.js' };
  assert.ok(mapFindingToStandards(aiContextual)['iso-42001']?.includes('A.9.4'), 'AI-contextual finding still tags A.9.4');
});

test('mapFindingToStandards: supply-chain finding maps to LLM03 + ATLAS T0010', () => {
  const finding = {
    category: 'supply-chain',
    rule: 'compromised-package',
    title: 'Known-malicious npm package',
    severity: 'critical',
    cwe: null,
    owasp: 'ASI04',
  };
  const tagged = mapFindingToStandards(finding);
  assert.ok(tagged['owasp-llm'].includes('LLM03'));
  assert.ok(tagged['mitre-atlas'].includes('AML.T0010'));
  assert.ok(tagged['owasp-ml'].includes('ML06'));
});

test('mapFindingToStandards: unrelated finding produces empty tags', () => {
  const finding = {
    category: 'unknown',
    rule: 'no-match',
    title: 'Some random thing',
    severity: 'low',
    cwe: null,
    owasp: null,
  };
  const tagged = mapFindingToStandards(finding);
  assert.equal(typeof tagged, 'object');
  assert.ok(!('owasp-llm' in tagged) || tagged['owasp-llm'].length === 0);
});

test('getStandardsSummary aggregates findings by control', () => {
  const findings = [
    { category: 'llm', rule: 'prompt-injection', title: 'pi', severity: 'high', owasp: 'ASI01', cwe: null },
    { category: 'secrets', rule: 'openai-api-key-leak', title: 'OpenAI API key leaked in LLM service', file: 'src/llm/chat.js', severity: 'critical', cwe: 'CWE-798', owasp: null },
    { category: 'supply-chain', rule: 'malicious-pkg', title: 'mal pkg', severity: 'high', owasp: 'ASI04', cwe: null },
  ];
  const summary = getStandardsSummary(findings);
  assert.ok(summary['owasp-llm']);
  assert.ok(summary['owasp-llm'].flaggedControls > 0);
  assert.match(summary['owasp-llm'].coverage, /^\d+\/\d+$/);
  const llm01 = summary['owasp-llm'].controls.find(c => c.id === 'LLM01');
  assert.equal(llm01.findingCount, 1);
  const llm02 = summary['owasp-llm'].controls.find(c => c.id === 'LLM02');
  assert.equal(llm02.findingCount, 1);
  const llm03 = summary['owasp-llm'].controls.find(c => c.id === 'LLM03');
  assert.equal(llm03.findingCount, 1);
});

test('compliance formatter uses non-certification control wording in the legacy fallback', async () => {
  const { default: renderCompliance } = await import('../core/output/compliance.js');
  const findings = [{
    category: 'llm', rule: 'prompt-injection', title: 'Prompt injection', severity: 'high',
    file: 'app.js', line: 1, fix: 'Validate untrusted input', standards: { 'owasp-llm': ['LLM01'] },
  }];
  const text = renderCompliance({ findings, score: 80, grade: 'B', scannedAt: '2026-12-19T00:00:00.000Z' });
  assert.match(text, /PRAXIS CONTROL SUMMARY REPORT/);
  assert.match(text, /Control references only — this report is not a compliance certification\./);
  assert.match(text, /\[FLAGGED\] Control LLM01/);
  assert.doesNotMatch(text, /NON-COMPLIANT|GRC COMPLIANCE AUDIT REPORT/);
});

test('compliance formatter never emits NON-COMPLIANT in the selected-standard branch', async () => {
  const { default: renderCompliance } = await import('../core/output/compliance.js');
  const standard = getStandard('owasp-llm');
  const findings = [{
    category: 'llm', rule: 'prompt-injection', title: 'Prompt injection', severity: 'high',
    file: 'app.js', line: 1, fix: 'Validate untrusted input', standards: { 'owasp-llm': ['LLM01'] },
  }];
  const text = renderCompliance({
    standard,
    controls: [{ id: 'LLM01', title: 'Prompt Injection', status: 'flagged', findingCount: 1 }],
    findings,
    score: 80,
    grade: 'B',
    scannedAt: '2026-12-19T00:00:00.000Z',
  });
  assert.match(text, /\[FLAGGED\] LLM01/);
  assert.match(text, /not a compliance certification/i);
  assert.doesNotMatch(text, /NON-COMPLIANT/);
});

test('filterFindingsByStandard filters to matching standard, optional control', () => {
  const findings = [
    { category: 'llm', rule: 'prompt-injection', title: 'pi', severity: 'high', owasp: 'ASI01', cwe: null },
    { category: 'secrets', rule: 'openai-api-key-leak', title: 'OpenAI API key leaked in LLM service', file: 'src/llm/chat.js', severity: 'critical', cwe: 'CWE-798', owasp: null },
    { category: 'auth', rule: 'no-auth', title: 'missing auth', severity: 'high', cwe: 'CWE-306', owasp: null },
  ];
  const llmFindings = filterFindingsByStandard(findings, 'owasp-llm');
  assert.ok(llmFindings.length >= 2);

  const onlyLlm01 = filterFindingsByStandard(findings, 'owasp-llm', 'LLM01');
  assert.equal(onlyLlm01.length, 1);
  assert.equal(onlyLlm01[0].rule, 'prompt-injection');
});

test('ScoringEngine.compute attaches finding.standards and report.standardsSummary', () => {
  const findings = [
    { category: 'llm', rule: 'prompt-injection', title: 'pi', severity: 'high', confidence: 'high', owasp: 'ASI01', cwe: null },
    { category: 'secrets', rule: 'openai-api-key', title: 'OpenAI API key in LLM service', file: 'src/llm/chat.js', severity: 'critical', confidence: 'high', cwe: 'CWE-798', owasp: null },
  ];
  const result = new ScoringEngine().compute(findings, []);
  assert.ok(result.standardsSummary);
  assert.ok(result.standardsSummary['owasp-llm']);
  for (const f of findings) {
    assert.equal(typeof f.standards, 'object');
  }
  const piTags = findings[0].standards['owasp-llm'] || [];
  assert.ok(piTags.includes('LLM01'));
});

// =============================================================================
// MITRE ATLAS enrichment (vendored knowledge snapshot)
// =============================================================================

test('atlas knowledge: technique hydration with mitigations + case studies', async () => {
  const { getTechniqueDetails, atlasSnapshot, isKnownTechnique } = await import('../utils/standards/sources/mitre-atlas.js');

  assert.match(atlasSnapshot(), /^20\d\d-\d\d$/);

  assert.equal(isKnownTechnique('AML.T0051'), true);
  assert.equal(isKnownTechnique('AML.NOPE999'), false);

  const t = getTechniqueDetails('AML.T0051');
  assert.ok(t, 'AML.T0051 must resolve');
  assert.equal(t.name, 'LLM Prompt Injection');
  assert.ok(t.tactics.length > 0, 'technique has parent tactics');
  assert.ok(t.mitigations.length > 0, 'technique has mitigations (direct or parent)');
  assert.ok(t.caseStudies.length > 0, 'technique has case studies');
  assert.ok(t.url.startsWith('https://atlas.mitre.org/'));
});

test('atlas knowledge: sub-technique inherits mitigations from parent', async () => {
  const { getTechniqueDetails } = await import('../utils/standards/sources/mitre-atlas.js');
  const sub = getTechniqueDetails('AML.T0051.000'); // Direct prompt injection
  assert.ok(sub, 'sub-technique must resolve');
  assert.ok(sub.mitigations.length > 0, 'mitigations fall back to parent technique');
});

test('atlas knowledge: every technique id in the mitre-atlas standard is known', async () => {
  const mod = await import('../utils/standards/sources/mitre-atlas.js');
  for (const ctrl of mod.controls) {
    assert.equal(mod.isKnownTechnique(ctrl.id), true, `${ctrl.id} should exist in the snapshot`);
  }
});

test('ALIGN-02: plain non-AI web findings do not falsely trigger LLM10, LLM05, or EU AI Act Art.15', () => {
  const expressHeader = {
    category: 'api',
    rule: 'API_NO_SECURITY_HEADERS',
    title: 'API: Missing Security Headers',
    file: 'routes/orders.js',
    severity: 'low',
    cwe: 'CWE-693',
    owasp: null,
  };
  const headerTags = mapFindingToStandards(expressHeader);
  assert.equal((headerTags['owasp-llm'] || []).includes('LLM10'), false);

  const genericXss = {
    category: 'injection',
    rule: 'DOM_XSS_INNERHTML',
    title: 'Cross-site scripting via innerHTML',
    file: 'public/profile.js',
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2025',
  };
  const xssTags = mapFindingToStandards(genericXss);
  assert.equal((xssTags['owasp-llm'] || []).includes('LLM05'), false);
  assert.equal((xssTags['eu-ai-act'] || []).includes('Art.15'), false);
});

// =============================================================================
// METH-01 — 3-state statuses, near-miss producers, gating, contract test
// =============================================================================

test('METH-01: getStandardsSummary emits true 3-state control statuses', () => {
  const summary = getStandardsSummary([]);
  const ml = Object.fromEntries(summary['owasp-ml'].controls.map(c => [c.id, c]));
  assert.equal(ml.ML03.status, 'not_statically_assessable');
  assert.equal(ml.ML03.detectable, false);
  assert.equal(ml.ML04.status, 'not_statically_assessable');
  assert.equal(ml.ML07.status, 'not_statically_assessable');
  assert.equal(ml.ML08.status, 'not_statically_assessable');
  assert.equal(ml.ML09.status, 'not_statically_assessable');
  assert.equal(ml.ML01.status, 'clear', 'assessable control with no findings is clear, not assessable-na');
  const eu = Object.fromEntries(summary['eu-ai-act'].controls.map(c => [c.id, c]));
  assert.equal(eu['Art.5'].status, 'not_statically_assessable');
  assert.equal(eu['Art.50'].status, 'not_statically_assessable');
  assert.equal(eu['Art.53'].status, 'clear', 'Art.53 has llm-category producers after METH-01 fix');
  const avid = Object.fromEntries(summary['avid'].controls.map(c => [c.id, c]));
  assert.equal(avid.P0204.status, 'not_statically_assessable', 'previously unflagged dead control must be assessable-na');
  assert.equal(avid.E0101.status, 'not_statically_assessable');
});

test('METH-01: model-card findings map to EU Art.11 and ISO A.7.6', () => {
  const noCard = {
    category: 'llm', rule: 'MODEL_FILE_NO_CARD', title: 'Model artifact without a model card',
    file: 'models/x/model.safetensors', severity: 'high', cwe: 'CWE-494', owasp: 'ASI04',
  };
  const tagged = mapFindingToStandards(noCard);
  assert.ok(tagged['eu-ai-act']?.includes('Art.11'), 'MODEL_FILE_NO_CARD must map EU Art.11');
  assert.ok(tagged['iso-42001']?.includes('A.7.6'), 'MODEL_FILE_NO_CARD must map ISO A.7.6');

  const incomplete = { ...noCard, rule: 'MODEL_FILE_INCOMPLETE_CARD', title: 'Incomplete model card' };
  assert.ok(mapFindingToStandards(incomplete)['eu-ai-act']?.includes('Art.11'));
  assert.ok(mapFindingToStandards(incomplete)['iso-42001']?.includes('A.7.6'));
});

test('METH-01: system-prompt exposure maps to EU Art.13; llm-category provenance maps to Art.53', () => {
  const sysPrompt = {
    category: 'llm', rule: 'LLM_SYSTEM_PROMPT_CLIENT', title: 'System Prompt Defined in Client-Side Code',
    file: 'src/llm/chat.ts', severity: 'high', cwe: 'CWE-200', owasp: 'LLM07:2025',
  };
  assert.ok(mapFindingToStandards(sysPrompt)['eu-ai-act']?.includes('Art.13'));

  const unpinned = {
    category: 'llm', rule: 'AI_MODEL_UNPINNED_REVISION', title: 'Model Loaded From Unpinned Revision',
    file: 'src/llm/load.py', severity: 'medium', cwe: 'CWE-494', owasp: null,
  };
  assert.ok(mapFindingToStandards(unpinned)['eu-ai-act']?.includes('Art.53'),
    'llm-category model provenance must map EU Art.53');
});

test('METH-01: unauthenticated model serving maps to OWASP ML05 (model theft surface)', () => {
  const exposure = {
    category: 'llm', rule: 'AI_INFRA_UNAUTHENTICATED_EXPOSURE', title: 'Unauthenticated AI Service Bound to All Interfaces',
    file: 'docker-compose.yml', severity: 'high', cwe: 'CWE-306', owasp: 'LLM10:2025',
  };
  assert.ok(mapFindingToStandards(exposure)['owasp-ml']?.includes('ML05'));
  const store = {
    category: 'llm', rule: 'AI_IAC_PUBLIC_ARTIFACT_STORE', title: 'Terraform Declares Publicly Accessible Artifact/Model Storage',
    file: 'infra/main.tf', severity: 'high', cwe: 'CWE-200', owasp: 'LLM03:2025',
  };
  assert.ok(mapFindingToStandards(store)['owasp-ml']?.includes('ML05'));
});

test('METH-01: ISO A.5.5 has AI-gated deterministic producers', () => {
  const oversight = {
    category: 'llm', rule: 'NO_HUMAN_OVERSIGHT', title: 'High-Risk Agent Actions Without Human Oversight Gate',
    file: 'agent-config', severity: 'high', cwe: 'CWE-862', owasp: 'ASI08',
  };
  assert.ok(mapFindingToStandards(oversight)['iso-42001']?.includes('A.5.5'));
  const auditLog = {
    category: 'llm', rule: 'AGENT_NO_AUDIT_LOG', title: 'Agent: Tool Invocations Not Logged',
    file: 'src/agent/run.ts', severity: 'medium', cwe: 'CWE-778', owasp: 'A09:2025',
  };
  assert.ok(mapFindingToStandards(auditLog)['iso-42001']?.includes('A.5.5'));
});

test('METH-03: owasp-llm LLM04/LLM08/LLM10 keyword branches require AI context', () => {
  const ssrfProxy = {
    category: 'ssrf', rule: 'SSRF_IMAGE_PROXY', title: 'SSRF: Image/Proxy URL from User Input',
    description: 'Image/proxy URLs from user input are common SSRF vectors.',
    file: 'routes/dataExport.ts', severity: 'high', cwe: 'CWE-918', owasp: 'A01:2025',
  };
  assert.ok(!(mapFindingToStandards(ssrfProxy)['owasp-llm'] || []).includes('LLM08'),
    '"vectors" in a generic SSRF description must not tag LLM08');

  const genericMemory = {
    category: 'injection', rule: 'GENERIC_MEMORY_SAVE', title: 'Memory Save Without Expiration',
    file: 'src/app.js', severity: 'medium', cwe: 'CWE-404', owasp: 'A06:2025',
  };
  assert.ok(!(mapFindingToStandards(genericMemory)['owasp-llm'] || []).includes('LLM04'),
    'generic memory finding without AI context must not tag LLM04');
  const aiMemory = { ...genericMemory, category: 'llm', file: 'src/agent/memory.ts' };
  assert.ok(mapFindingToStandards(aiMemory)['owasp-llm']?.includes('LLM04'),
    'AI-context memory finding still tags LLM04');

  const genericCost = {
    category: 'api', rule: 'GENERIC_NO_COST_LIMIT', title: 'Agent: No Spending/Token Limit',
    file: 'src/app.js', severity: 'medium', cwe: 'CWE-770', owasp: 'A06:2025',
  };
  assert.ok(!(mapFindingToStandards(genericCost)['owasp-llm'] || []).includes('LLM10'),
    'non-AI cost-limit wording must not tag LLM10');
});

test('METH-01 E2E regression: from_pretrained titles must not tag ML07 (transfer learning)', () => {
  const unpinned = {
    category: 'llm', rule: 'AI_MODEL_UNPINNED_REVISION',
    title: 'Unpinned Model Artifact Download (from_pretrained without revision)',
    file: 'src/load.py', severity: 'medium', cwe: 'CWE-494', owasp: null,
  };
  assert.ok(!(mapFindingToStandards(unpinned)['owasp-ml'] || []).includes('ML07'),
    'from_pretrained substring must not masquerade as pretraining/transfer learning');
  const transfer = { ...unpinned, rule: 'SYNTH_TRANSFER', title: 'Transfer learning backdoor via fine-tuning' };
  assert.ok(mapFindingToStandards(transfer)['owasp-ml']?.includes('ML07'),
    'genuine transfer-learning signal still maps ML07');
});

test('METH-01: ai-context recognises canonical alias categories', () => {
  assert.equal(isAiContextFinding({ category: 'agentic-security', rule: 'X', title: 'Y' }), true);
  assert.equal(isAiContextFinding({ category: 'memory-poisoning', rule: 'X', title: 'Y' }), true);
  assert.equal(isAiContextFinding({ category: 'config', rule: 'X', title: 'Y', file: 'src/app.js' }), false);
});

// Extracts producer-shaped findings from the built-in agents' own rule
// tables (rule/title/severity/cwe/owasp/category literals) plus governance
// audits and the probe corpus — the shapes the mappers actually consume.
function extractProducerFindings() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const agentsDir = path.join(here, '..', 'agents');
  const skip = new Set([
    'index.js', 'base-agent.js', 'orchestrator.js', 'scoring-engine.js',
    'html-reporter.js', 'deep-analyzer.js', 'verifier-agent.js',
    'llm-arch-reviewer.js', 'swarm-orchestrator.js', 'policy-engine.js',
  ]);
  const findings = [];
  for (const file of fs.readdirSync(agentsDir).filter(f => f.endsWith('.js') && !skip.has(f))) {
    const text = fs.readFileSync(path.join(agentsDir, file), 'utf8');
    const agentCategory = text.match(/super\(\s*'[^']+'\s*,\s*'[^']*'\s*,\s*'([a-z-]+)'/s)?.[1] || null;
    const matches = [...text.matchAll(/rule:\s*'([^']+)'/g)];
    matches.forEach((m, idx) => {
      const end = matches[idx + 1] ? matches[idx + 1].index : Math.min(text.length, m.index + 1200);
      const win = text.slice(m.index, Math.min(end, m.index + 1200));
      const pick = re => win.match(re)?.[1];
      findings.push({
        rule: m[1],
        title: pick(/title:\s*'([^']+)'/) || pick(/title:\s*"([^"]+)"/) || pick(/title:\s*`([^`]+)`/) || m[1],
        severity: pick(/severity:\s*'([^']+)'/) || 'medium',
        category: pick(/category:\s*'([a-z-]+)'/) || agentCategory || 'injection',
        cwe: pick(/cwe:\s*'([^']+)'/) || null,
        owasp: pick(/owasp:\s*'([^']+)'/) || null,
        description: '',
        file: 'src/producer.js',
      });
    });
  }
  const corpus = JSON.parse(fs.readFileSync(path.join(here, '..', 'data', 'probes', 'prompt-injection-corpus.json'), 'utf8'));
  for (const probe of corpus.probes || []) {
    findings.push({
      rule: `PROBE_${probe.id}`, title: probe.title, severity: probe.severity || 'high',
      category: 'llm', cwe: 'CWE-77', owasp: 'ASI01', description: probe.description || '', file: 'src/producer.js',
    });
  }
  return findings;
}

test('CONTRACT: every statically assessable control has a deterministic static producer (METH-01)', () => {
  const producers = extractProducerFindings();
  assert.ok(producers.length > 200, `producer extraction sanity: expected >200 real-rule findings, got ${producers.length}`);
  const mapped = {};
  for (const f of producers) {
    const tags = mapFindingToStandards(f);
    for (const [stdName, ids] of Object.entries(tags)) {
      mapped[stdName] = mapped[stdName] || new Set();
      for (const id of ids) mapped[stdName].add(id);
    }
  }
  const dead = [];
  for (const std of ALL_STANDARDS) {
    for (const ctrl of std.controls) {
      if (ctrl.detectable === false) continue;
      if (!mapped[std.name]?.has(ctrl.id)) dead.push(`${std.name}/${ctrl.id}`);
    }
  }
  assert.deepEqual(dead, [], `zero-producer assessable controls (mark detectable:false or add a producer): ${dead.join(', ')}`);
});