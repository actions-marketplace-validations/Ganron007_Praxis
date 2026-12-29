/**
 * Smoke tests for ModelFileScanner.
 *
 * Builds a synthetic model file inside a tmp dir and asserts the scanner
 * flags the right risk class.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { ModelFileScanner } from '../agents/model-file-scanner.js';

function mkTmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-modelfix-'));
}

function writeFakePickle(filePath, opts = {}) {
  // Synthesize a minimal pickle stream containing GLOBAL + REDUCE opcodes
  // that reference posix.system. Not intended to be executable — just to
  // match the static signature the scanner looks for.
  const parts = [];
  parts.push(Buffer.from([0x80, 0x04]));
  parts.push(Buffer.from('cposix\nsystem\n', 'binary'));
  parts.push(Buffer.from([0x52]));
  if (opts.benign) {
    parts.push(Buffer.from('benign-tensor-bytes-no-dangerous-symbols', 'binary'));
  }
  parts.push(Buffer.from([0x2E]));
  fs.writeFileSync(filePath, Buffer.concat(parts));
}

function writeFakeSafeTensors(filePath) {
  // SafeTensors header: 8-byte little-endian length + JSON header + data.
  const header = Buffer.from(JSON.stringify({ __metadata__: { format: 'pt' } }));
  const len = Buffer.alloc(8);
  len.writeBigUInt64LE(BigInt(header.length), 0);
  fs.writeFileSync(filePath, Buffer.concat([len, header, Buffer.from('weights')]));
}

test('flags pickle-format models with high severity', async () => {
  const dir = mkTmp();
  const file = path.join(dir, 'model.pt');
  writeFakePickle(file);
  fs.writeFileSync(path.join(dir, 'README.md'), '# model card\n');

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  const formatF = findings.find(f => f.rule === 'MODEL_FILE_PICKLE_FORMAT');
  assert.ok(formatF, 'expected MODEL_FILE_PICKLE_FORMAT finding');
  assert.equal(formatF.severity, 'high');
  assert.equal(formatF.cwe, 'CWE-502');
});

test('flags pickle artifact that imports a dangerous module as critical', async () => {
  const dir = mkTmp();
  const file = path.join(dir, 'evil.pkl');
  writeFakePickle(file);
  fs.writeFileSync(path.join(dir, 'MODEL_CARD.md'), '# card\n');

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  const danger = findings.find(f => f.rule === 'MODEL_FILE_PICKLE_DANGEROUS_IMPORT');
  assert.ok(danger, 'expected MODEL_FILE_PICKLE_DANGEROUS_IMPORT finding');
  assert.equal(danger.severity, 'critical');
});

test('safetensors only emits low-severity informational finding', async () => {
  const dir = mkTmp();
  fs.writeFileSync(path.join(dir, 'README.md'), 'card');
  writeFakeSafeTensors(path.join(dir, 'weights.safetensors'));

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  const f = findings.find(x => x.rule === 'MODEL_FILE_SAFETENSORS');
  assert.ok(f);
  assert.equal(f.severity, 'low');
  assert.ok(!findings.some(x => x.rule === 'MODEL_FILE_PICKLE_FORMAT'));
});

test('flags missing model card alongside model artifact', async () => {
  const dir = mkTmp();
  writeFakeSafeTensors(path.join(dir, 'weights.safetensors'));

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  const card = findings.find(f => f.rule === 'MODEL_FILE_NO_CARD');
  assert.ok(card, 'expected MODEL_FILE_NO_CARD finding');
  assert.equal(card.severity, 'low');
});

test('returns empty when no model files are present', async () => {
  const dir = mkTmp();
  fs.writeFileSync(path.join(dir, 'app.py'), 'print("hello")\n');

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  assert.deepEqual(findings, []);
});

test('shouldRun returns true when models or Python detected, false otherwise', () => {
  const scanner = new ModelFileScanner();
  
  // Model files present
  assert.equal(scanner.shouldRun({ hasModelFiles: true }), true);
  
  // Python detected
  assert.equal(scanner.shouldRun({ languages: new Set(['python']) }), true);
  assert.equal(scanner.shouldRun({ languages: ['python'] }), true);
  
  // Neither detected
  assert.equal(scanner.shouldRun({ hasModelFiles: false, languages: ['javascript', 'go'] }), false);
});

function writeStoreZip(filePath, entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 8); // store (method 0)
    lfh.writeUInt32LE(data.length, 18);
    lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);

    localParts.push(lfh, nameBuf, data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 10);
    cdh.writeUInt32LE(data.length, 20);
    cdh.writeUInt32LE(data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    cdParts.push(cdh, nameBuf);

    offset += 30 + nameBuf.length + data.length;
  }

  const cd = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);

  fs.writeFileSync(filePath, Buffer.concat([...localParts, cd, eocd]));
}

test('ignores nt/posix byte sequences inside ZIP tensor blobs while flagging malicious data.pkl', async () => {
  const dir = mkTmp();
  fs.writeFileSync(path.join(dir, 'README.md'), '# model card\n');

  // Benign PyTorch-style ZIP whose data.pkl only imports collections.OrderedDict
  // while raw tensor data contains arbitrary "nt" / "posix" byte pairs.
  const benignPkl = Buffer.from('\x80\x02ccollections\nOrderedDict\n)\x52.', 'binary');
  const tensorBytes = Buffer.from('float-tensor-bytes-nt-posix-random-data', 'binary');
  writeStoreZip(path.join(dir, 'benign.pt'), [
    { name: 'benign/data.pkl', data: benignPkl },
    { name: 'benign/data/0', data: tensorBytes },
  ]);

  // Malicious PyTorch ZIP with STACK_GLOBAL posix.system inside data.pkl
  const evilPkl = Buffer.from([
    0x80, 0x04,
    0x8c, 0x05, ...Buffer.from('posix'),
    0x8c, 0x06, ...Buffer.from('system'),
    0x93, 0x52, 0x2e,
  ]);
  writeStoreZip(path.join(dir, 'malicious.pt'), [
    { name: 'malicious/data/0', data: tensorBytes },
    { name: 'malicious/data.pkl', data: evilPkl },
  ]);

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  const benignDanger = findings.filter(f => f.file.endsWith('benign.pt') && f.rule === 'MODEL_FILE_PICKLE_DANGEROUS_IMPORT');
  const evilDanger = findings.filter(f => f.file.endsWith('malicious.pt') && f.rule === 'MODEL_FILE_PICKLE_DANGEROUS_IMPORT');
  assert.equal(benignDanger.length, 0, 'benign ZIP tensor bytes must not trigger critical pickle import');
  assert.equal(evilDanger.length, 1, 'malicious STACK_GLOBAL inside ZIP data.pkl must trigger critical import');
});

test('flags incomplete model card and skips complete EU AI Act model card', async () => {
  const incompleteDir = mkTmp();
  writeFakeSafeTensors(path.join(incompleteDir, 'weights.safetensors'));
  fs.writeFileSync(path.join(incompleteDir, 'MODEL_CARD.md'), '# My Model\nSmall draft.');

  const scanner = new ModelFileScanner();
  const incFindings = await scanner.analyze({ rootPath: incompleteDir });
  assert.ok(incFindings.some(f => f.rule === 'MODEL_FILE_INCOMPLETE_CARD'));

  const completeDir = mkTmp();
  writeFakeSafeTensors(path.join(completeDir, 'weights.safetensors'));
  fs.writeFileSync(path.join(completeDir, 'MODEL_CARD.md'), [
    '# SecLLM-7B Model Card',
    '## License',
    'Apache-2.0',
    '## Intended Use',
    'Security triage assistant for developer pipelines.',
    '## Training Data',
    'Curated security advisory dataset.',
    '## Limitations and Risks',
    'May hallucinate under adversarial prompts; do not deploy unsupervised.',
    '## Base Model',
    'Fine-tuned from meta-llama/Llama-3.2-1B (source: Meta).',
    '## Evaluation',
    'Benchmark accuracy 91.2% on the internal security triage eval set.',
  ].join('\n'));
  const compFindings = await scanner.analyze({ rootPath: completeDir });
  assert.equal(compFindings.filter(f => f.rule === 'MODEL_FILE_INCOMPLETE_CARD').length, 0);
});

test('METH-04: ZIP PyTorch checkpoint without dangerous symbols still gets PICKLE_REDUCE', async () => {
  const dir = mkTmp();
  fs.writeFileSync(path.join(dir, 'README.md'), '# model card\n');
  // benign data.pkl: GLOBAL collections.OrderedDict + REDUCE opcode, no
  // known-dangerous symbol — previously ZIPs skipped the opcode scan.
  const benignPkl = Buffer.from('\x80\x02ccollections\nOrderedDict\n)\x52.', 'binary');
  writeStoreZip(path.join(dir, 'checkpoint.pt'), [
    { name: 'checkpoint/data.pkl', data: benignPkl },
    { name: 'checkpoint/data/0', data: Buffer.from('tensor-bytes', 'binary') },
  ]);

  const scanner = new ModelFileScanner();
  const findings = await scanner.analyze({ rootPath: dir });
  const reduce = findings.find(f => f.rule === 'MODEL_FILE_PICKLE_REDUCE' && f.file.endsWith('checkpoint.pt'));
  assert.ok(reduce, 'ZIP checkpoint must receive MODEL_FILE_PICKLE_REDUCE when GLOBAL+REDUCE present');
  assert.equal(reduce.severity, 'medium');
  assert.equal(findings.some(f => f.rule === 'MODEL_FILE_PICKLE_DANGEROUS_IMPORT' && f.file.endsWith('checkpoint.pt')), false);
});
