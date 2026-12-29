/**
 * BENCH-02 Paired AI Ground-Truth Corpus gate.
 *
 * Every pair in ./benchmark/ai-corpus.js runs end-to-end through the real
 * Orchestrator + built-in agents (no private regex shortcuts). Exit gate:
 * Precision >= 90%, Recall >= 85%, Hard-Negative FPR <= 5%.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildOrchestrator } from '../agents/index.js';
import { PAIRED_CASES } from './benchmark/ai-corpus.js';

describe('BENCH-02 paired AI ground-truth corpus', () => {
  it('corpus has >= 25 pairs and every pair discriminates through the Orchestrator', async () => {
    assert.ok(PAIRED_CASES.length >= 25, `expected >= 25 pairs, got ${PAIRED_CASES.length}`);
    const orch = buildOrchestrator();
    let tp = 0;
    let fp = 0;
    const failures = [];

    for (const pair of PAIRED_CASES) {
      for (const side of ['vuln', 'safe']) {
        const spec = pair[side];
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-bench02-'));
        try {
          fs.writeFileSync(path.join(dir, spec.file), spec.code + '\n');
          const res = await orch.runAll(dir, { quiet: true });
          const rules = res.findings.map(f => f.rule);
          const matched = rules.some(r => pair.expect.some(e => r.startsWith(e)));
          if (side === 'vuln' && matched) tp++;
          if (side === 'safe' && matched) fp++;
          if (side === 'vuln' && !matched) failures.push(`${pair.id}/vuln: expected any of [${pair.expect.join(', ')}], got [${[...new Set(rules)].join(', ')}]`);
          if (side === 'safe' && matched) failures.push(`${pair.id}/safe: expected no [${pair.expect.join(', ')}], got [${[...new Set(rules)].join(', ')}]`);
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      }
    }

    const total = PAIRED_CASES.length;
    const recall = tp / total;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const hardNegativeFpr = fp / total;
    assert.ok(recall >= 0.85, `recall ${recall.toFixed(2)} < 0.85 (TP=${tp}/${total}); failures:\n${failures.join('\n')}`);
    assert.ok(precision >= 0.9, `precision ${precision.toFixed(2)} < 0.90 (TP=${tp} FP=${fp}); failures:\n${failures.join('\n')}`);
    assert.ok(hardNegativeFpr <= 0.05, `hard-negative FPR ${hardNegativeFpr.toFixed(2)} > 0.05 (FP=${fp}/${total}); failures:\n${failures.join('\n')}`);
    assert.deepEqual(failures, [], `pair failures:\n${failures.join('\n')}`);
  });
});
