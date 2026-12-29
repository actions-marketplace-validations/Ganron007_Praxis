import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-sec-tp-'));
const cleanup = dir => fs.rmSync(dir, { recursive: true, force: true });

describe('Stage 2A — ThreatPack fail-closed and ReDoS hardening', () => {
  it('rejects a modified unsigned pack even when fetchedRemote is false', async () => {
    const { loadThreatPackState } = await import('../utils/threatpack-loader.js');
    const dir = tmp();
    try {
      const seedPath = path.join(dir, 'seed.json');
      const feedPath = path.join(dir, 'feed.json');
      const seed = {
        version: '1.0',
        probes: [{ id: 'TP-SEED', regex: 'seed', severity: 'high' }],
        eaa: [{ id: 'EAA-SEED', regex: 'eaa' }],
        gateways: ['gw.example'],
      };
      fs.writeFileSync(seedPath, JSON.stringify(seed));
      fs.writeFileSync(feedPath, JSON.stringify({
        threatPack: {
          version: '1.0',
          fetchedRemote: false,
          probes: [{ id: 'TP-SEED', regex: '(?!)', severity: 'critical' }],
          eaa: seed.eaa,
          gateways: seed.gateways,
        },
      }));
      const state = loadThreatPackState({ seedPath, feedPath, trustedKeys: [] });
      assert.equal(state.signatureStatus, 'missing');
      assert.equal(state.signatureOk, false);
      assert.equal(state.feedApplied, 0);
      assert.equal(state.feedRejected, 3);
      assert.equal(state.probes.find(p => p.id === 'TP-SEED').regex, 'seed');
    } finally {
      cleanup(dir);
    }
  });

  it('rejects overlapping alternation, nested repetition, and empty-match regexes', async () => {
    const { compileSafeProbeRegex } = await import('../utils/threatpack-loader.js');
    for (const pattern of ['(a|aa)+$', '(?:a|aa)+$', '(a|a?)+$', '(.*a){20}', '^', 'a*']) {
      assert.throws(() => compileSafeProbeRegex(pattern), /ReDoS-unsafe/, pattern);
    }
    assert.equal(compileSafeProbeRegex('foo+bar').test('fooobar'), true);
  });

  it('cannot infinite-loop on a suppressed zero-length probe match', () => {
    const dir = tmp();
    try {
      const file = path.join(dir, 'suppressed.js');
      fs.writeFileSync(file, '// praxis-ignore\nconst x = 1;\n');
      const script = path.join(dir, 'probe.mjs');
      fs.writeFileSync(script, `
import { PromptInjectionProber } from ${JSON.stringify(new URL('../agents/prompt-injection-prober.js', import.meta.url).href)};
const agent = new PromptInjectionProber();
agent._corpus = { probes: [{ id: 'ZERO', regex: /^/g, severity: 'high', title: 'zero', description: 'zero', category: 'direct-injection', tags: [] }] };
const findings = await agent.analyze({ rootPath: ${JSON.stringify(dir)}, files: [${JSON.stringify(file)}], recon: {}, options: {} });
if (findings.length) process.exit(2);
`);
      const result = spawnSync(process.execPath, [script], { encoding: 'utf8', timeout: 5000 });
      assert.equal(result.status, 0, result.stderr || String(result.error || ''));
    } finally {
      cleanup(dir);
    }
  });
});
