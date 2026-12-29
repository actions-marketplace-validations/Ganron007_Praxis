/**
 * Model File Scanner
 * ===================
 *
 * Finds machine-learning model artifacts in the repository and flags risky
 * formats. Pickle-based formats (.pkl/.pt/.pth/.ckpt/pytorch_model.bin)
 * execute arbitrary code on load — adversaries embed `os.system` payloads
 * via `__reduce__` to gain RCE. SafeTensors and GGUF are safer but still
 * benefit from a model-card / origin check.
 *
 * Risk classes:
 *   - pickle-based (.pkl, .pt, .pth, .ckpt, pytorch_model.bin)  → critical/high
 *   - safetensors (.safetensors)                                → low/informational
 *   - gguf, onnx, h5, pb                                        → low
 *   - missing MODEL_CARD.md / README.md alongside weights       → low
 *
 * References: ProtectAI ModelScan, Trail of Bits "PyTorch Pickle Risks".
 *
 * Maps to: OWASP LLM03 / LLM04, MITRE ATLAS AML.T0010 / AML.T0018,
 *          OWASP ML Top 10 ML06 / ML10.
 */

import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import fg from '../core/glob.js';
import { BaseAgent, createFinding } from './base-agent.js';

const MODEL_GLOBS = [
  '**/*.pkl', '**/*.pickle',
  '**/*.pt', '**/*.pth',
  '**/*.ckpt',
  '**/*.safetensors',
  '**/*.gguf',
  '**/*.onnx',
  '**/*.h5', '**/*.hdf5',
  '**/*.pb',
  '**/pytorch_model.bin',
  '**/model.bin',
  '**/consolidated.*.bin',
];

const PICKLE_EXTS = new Set(['.pkl', '.pickle', '.pt', '.pth', '.ckpt']);
const SAFE_EXTS = new Set(['.safetensors']);
const NEUTRAL_EXTS = new Set(['.gguf', '.onnx', '.h5', '.hdf5', '.pb']);

// Modules whose import via pickle GLOBAL/STACK_GLOBAL opcodes is high-risk RCE/exfil.
// Short module names like `posix` and `nt` MUST be matched as parsed pickle module
// symbols (never raw binary substrings, or random tensor float bytes trigger FPs).
const PICKLE_DANGEROUS_EXACT_MODULES = new Set([
  'posix', 'nt', 'os', 'subprocess', 'commands', 'builtins', '__builtin__',
  'pty', 'shutil', 'ctypes', 'webbrowser',
]);

// Compound module.attr symbols safe to match either via parsed pickle opcodes
// or with identifier-boundary checks inside extracted pickle byte streams.
const PICKLE_DANGEROUS_MODULES = [
  'os.system', 'os.popen', 'os.exec',
  'posix.system', 'posix.popen', 'nt.system', 'nt.popen',
  'subprocess.Popen', 'subprocess.call', 'subprocess.run',
  'commands.getoutput',
  'builtins.eval', 'builtins.exec', 'builtins.compile',
  '__builtin__.eval', '__builtin__.exec',
  'shutil.rmtree',
  'pty.spawn',
  'socket.socket',
  'requests.get', 'urllib.request',
  '__reduce__', '__reduce_ex__',
];

const PICKLE_SYMBOL_PATTERNS = PICKLE_DANGEROUS_MODULES.map(sym => ({
  sym,
  re: new RegExp(`(?<![A-Za-z0-9_])${sym.replace(/\./g, '\\.')}(?![A-Za-z0-9_])`),
}));

const PICKLE_OPCODE_GLOBAL = 0x63;   // 'c' — GLOBAL (push module.attr onto stack)
const PICKLE_OPCODE_REDUCE = 0x52;   // 'R' — call callable with args (the dangerous one)
const PICKLE_OPCODE_INST = 0x69;     // 'i' — INST (also reduce-like)
const PICKLE_OPCODE_STACK_GLOBAL = 0x93; // STACK_GLOBAL (proto 4)

const MAX_BYTES_TO_SCAN = 5 * 1024 * 1024; // 5MB head — more than enough to see opcodes

export class ModelFileScanner extends BaseAgent {
  constructor() {
    super(
      'ModelFileScanner',
      'Detects risky ML model artifacts (pickle, safetensors, gguf) and missing model cards',
      'llm'
    );
  }

  shouldRun(recon) {
    if (recon?.hasModelFiles) return true;
    const langs = recon?.languages;
    if (langs && (langs instanceof Set ? langs.has('python') : langs.includes?.('python'))) {
      return true;
    }
    return false;
  }

  async analyze(context) {
    const { rootPath } = context;
    const findings = [];

    let modelFiles;
    try {
      modelFiles = await fg(MODEL_GLOBS, {
        cwd: rootPath,
        absolute: true,
        onlyFiles: true,
        dot: false,
        ignore: ['**/node_modules/**', '**/.git/**', '**/dist/**', '**/build/**'],
      });
    } catch {
      return findings;
    }

    if (modelFiles.length === 0) return findings;

    const directoriesWithModels = new Set();

    for (const file of modelFiles) {
      directoriesWithModels.add(path.dirname(file));
      const ext = path.extname(file).toLowerCase();
      const relPath = path.relative(rootPath, file).replace(/\\/g, '/');

      if (PICKLE_EXTS.has(ext) || /pytorch_model\.bin$|consolidated\..*\.bin$|^model\.bin$/.test(path.basename(file))) {
        findings.push(...this._inspectPickle(file, relPath));
      } else if (SAFE_EXTS.has(ext)) {
        findings.push(this._informational(file, relPath, 'safetensors',
          'SafeTensors is the recommended safe format. Verify the file came from a trusted source and matches a published checksum.'));
      } else if (NEUTRAL_EXTS.has(ext)) {
        findings.push(this._informational(file, relPath, ext.replace('.', ''),
          'Non-pickle model artifact. Verify origin and checksums; some loaders (e.g. ONNX custom ops) can still execute attacker-controlled code.'));
      }
    }

    for (const dir of directoriesWithModels) {
      const sample = modelFiles.find(f => path.dirname(f) === dir);
      if (!sample) continue;
      const cardPath = this._findModelCardPath(dir);
      if (!cardPath) {
        findings.push(createFinding({
          evidenceTier: 'proven',
          file: sample,
          line: 0,
          severity: 'low',
          category: 'llm',
          rule: 'MODEL_FILE_NO_CARD',
          title: 'Model artifact without a model card',
          description: 'No MODEL_CARD.md / README.md / model_card.* alongside the model artifact. Model cards document training data, intended use, and limitations.',
          matched: path.relative(rootPath, dir).replace(/\\/g, '/'),
          confidence: 'medium',
          owasp: 'ASI04',
          fix: 'Add a MODEL_CARD.md describing source, training data, intended use, license, and known limitations.',
        }));
      } else {
        const missing = this._missingCardSections(cardPath);
        if (missing.length >= 2) {
          findings.push(createFinding({
            evidenceTier: 'proven',
            file: cardPath,
            line: 1,
            severity: 'low',
            category: 'llm',
            rule: 'MODEL_FILE_INCOMPLETE_CARD',
            title: 'Model card missing governance & provenance metadata',
            description: `Model documentation (${path.basename(cardPath)}) omits key EU AI Act / Model Card fields: ${missing.join(', ')}.`,
            matched: missing.join(', '),
            confidence: 'medium',
            cwe: 'CWE-1059',
            owasp: 'LLM03:2025',
            fix: `Document ${missing.join(', ')} in ${path.basename(cardPath)} alongside model weights.`,
          }));
        }
      }
    }

    return findings;
  }

  /**
   * Extract inner `*.pkl` streams (e.g. PyTorch `archive/data.pkl`) from a ZIP
   * checkpoint using the central directory so tensor weight blobs are never
   * scanned as pickle opcodes.
   */
  _extractZipPickleBuffers(filePath) {
    let fd = null;
    try {
      fd = fs.openSync(filePath, 'r');
      const { size } = fs.fstatSync(fd);
      const tailLen = Math.min(size, 65536 + 22);
      const tailBuf = Buffer.alloc(tailLen);
      fs.readSync(fd, tailBuf, 0, tailLen, size - tailLen);

      let eocdPos = -1;
      for (let i = tailLen - 22; i >= 0; i--) {
        if (tailBuf.readUInt32LE(i) === 0x06054b50) {
          eocdPos = i;
          break;
        }
      }
      if (eocdPos === -1) return null;

      const cdSize = tailBuf.readUInt32LE(eocdPos + 12);
      const cdOffset = tailBuf.readUInt32LE(eocdPos + 16);
      if (!cdSize || cdOffset + cdSize > size || cdSize > 10 * 1024 * 1024) return null;

      const cdBuf = Buffer.alloc(cdSize);
      fs.readSync(fd, cdBuf, 0, cdSize, cdOffset);

      const pklBuffers = [];
      let pos = 0;
      while (pos + 46 <= cdBuf.length) {
        if (cdBuf.readUInt32LE(pos) !== 0x02014b50) break;
        const method = cdBuf.readUInt16LE(pos + 10);
        const compSize = cdBuf.readUInt32LE(pos + 20);
        const uncompSize = cdBuf.readUInt32LE(pos + 24);
        const nameLen = cdBuf.readUInt16LE(pos + 28);
        const extraLen = cdBuf.readUInt16LE(pos + 30);
        const commentLen = cdBuf.readUInt16LE(pos + 32);
        const localOffset = cdBuf.readUInt32LE(pos + 42);
        const name = cdBuf.toString('utf8', pos + 46, pos + 46 + nameLen);
        pos += 46 + nameLen + extraLen + commentLen;

        if (!name.toLowerCase().endsWith('.pkl')) continue;
        if (compSize > MAX_BYTES_TO_SCAN * 2 || uncompSize > MAX_BYTES_TO_SCAN * 2) continue;

        const lfh = Buffer.alloc(30);
        fs.readSync(fd, lfh, 0, 30, localOffset);
        if (lfh.readUInt32LE(0) !== 0x04034b50) continue;
        const lfhNameLen = lfh.readUInt16LE(26);
        const lfhExtraLen = lfh.readUInt16LE(28);
        const dataOffset = localOffset + 30 + lfhNameLen + lfhExtraLen;
        if (dataOffset + compSize > size) continue;

        const raw = Buffer.alloc(compSize);
        fs.readSync(fd, raw, 0, compSize, dataOffset);
        if (method === 0) {
          pklBuffers.push(raw.subarray(0, MAX_BYTES_TO_SCAN));
        } else if (method === 8) {
          pklBuffers.push(zlib.inflateRawSync(raw).subarray(0, MAX_BYTES_TO_SCAN));
        }
      }
      return pklBuffers.length > 0 ? Buffer.concat(pklBuffers) : null;
    } catch {
      return null;
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  /**
   * Scan pickle GLOBAL/INST (`c<mod>\n<attr>\n`) and STACK_GLOBAL (`\x93`)
   * sequences plus compound dotted dangerous symbols.
   */
  _findPickleDangerousSymbols(pickleBuf) {
    const hits = new Set();
    const len = pickleBuf.length;
    const recentStrings = [];

    for (let i = 0; i < len; i++) {
      const b = pickleBuf[i];
      if (b === PICKLE_OPCODE_GLOBAL || b === PICKLE_OPCODE_INST) {
        const nl1 = pickleBuf.indexOf(0x0a, i + 1);
        if (nl1 !== -1 && nl1 - i < 128) {
          const nl2 = pickleBuf.indexOf(0x0a, nl1 + 1);
          if (nl2 !== -1 && nl2 - nl1 < 128) {
            const mod = pickleBuf.toString('utf8', i + 1, nl1);
            const attr = pickleBuf.toString('utf8', nl1 + 1, nl2);
            if (PICKLE_DANGEROUS_EXACT_MODULES.has(mod) || PICKLE_DANGEROUS_MODULES.includes(`${mod}.${attr}`)) {
              hits.add(`${mod}.${attr}`);
            }
          }
        }
      } else if (b === 0x8c && i + 2 < len) {
        // SHORT_BINUNICODE
        const slen = pickleBuf[i + 1];
        if (i + 2 + slen <= len && slen < 128) {
          recentStrings.push(pickleBuf.toString('utf8', i + 2, i + 2 + slen));
          if (recentStrings.length > 4) recentStrings.shift();
        }
      } else if (b === 0x58 && i + 5 < len) {
        // BINUNICODE ('X' + u32le length)
        const slen = pickleBuf.readUInt32LE(i + 1);
        if (slen < 128 && i + 5 + slen <= len) {
          recentStrings.push(pickleBuf.toString('utf8', i + 5, i + 5 + slen));
          if (recentStrings.length > 4) recentStrings.shift();
        }
      } else if (b === PICKLE_OPCODE_STACK_GLOBAL && recentStrings.length >= 2) {
        const attr = recentStrings[recentStrings.length - 1];
        const mod = recentStrings[recentStrings.length - 2];
        if (PICKLE_DANGEROUS_EXACT_MODULES.has(mod) || PICKLE_DANGEROUS_MODULES.includes(`${mod}.${attr}`)) {
          hits.add(`${mod}.${attr}`);
        }
      }
    }

    const text = pickleBuf.toString('binary');
    for (const { sym, re } of PICKLE_SYMBOL_PATTERNS) {
      if (re.test(text)) hits.add(sym);
    }

    return [...hits];
  }

  _inspectPickle(filePath, relPath) {
    const findings = [];
    let headBuf;
    try {
      const fd = fs.openSync(filePath, 'r');
      const stat = fs.fstatSync(fd);
      const size = Math.min(stat.size, MAX_BYTES_TO_SCAN);
      headBuf = Buffer.alloc(size);
      fs.readSync(fd, headBuf, 0, size, 0);
      fs.closeSync(fd);
    } catch {
      return findings;
    }

    const isZip = headBuf.length >= 2 && headBuf[0] === 0x50 && headBuf[1] === 0x4B;

    findings.push(createFinding({
      evidenceTier: 'proven',
      file: filePath,
      line: 0,
      severity: 'high',
      category: 'llm',
      rule: 'MODEL_FILE_PICKLE_FORMAT',
      title: 'Pickle-based model format detected',
      description: 'Pickle-based model artifacts execute arbitrary Python on load via `__reduce__`. Loading a malicious file is equivalent to running its code. Treat any unverified pickle as untrusted.',
      matched: relPath,
      confidence: 'high',
      cwe: 'CWE-502',
      owasp: 'ASI04',
      fix: 'Convert to SafeTensors (`safetensors.torch.save_file`). If pickle is unavoidable, verify a SHA-256 you control before loading and load only inside a sandbox.',
    }));

    const pickleBuf = isZip ? this._extractZipPickleBuffers(filePath) : headBuf;
    const hits = pickleBuf ? this._findPickleDangerousSymbols(pickleBuf) : [];

    let hasReduce = false;
    let hasGlobal = false;
    // METH-04: also opcode-scan ZIP PyTorch checkpoints (pickleBuf holds the
    // extracted .pkl entries) — previously ZIPs without a known dangerous
    // symbol silently skipped the REDUCE check entirely.
    if (pickleBuf) {
      for (let i = 0; i < pickleBuf.length; i++) {
        const b = pickleBuf[i];
        if (b === PICKLE_OPCODE_REDUCE) hasReduce = true;
        else if (b === PICKLE_OPCODE_GLOBAL || b === PICKLE_OPCODE_STACK_GLOBAL || b === PICKLE_OPCODE_INST) hasGlobal = true;
        if (hasReduce && hasGlobal) break;
      }
    }

    if (hits.length > 0) {
      findings.push(createFinding({
        evidenceTier: 'proven',
        file: filePath,
        line: 0,
        severity: 'critical',
        category: 'llm',
        rule: 'MODEL_FILE_PICKLE_DANGEROUS_IMPORT',
        title: 'Pickle artifact imports a dangerous module',
        description: `Pickle stream references known-dangerous symbols: ${hits.slice(0, 5).join(', ')}. Loading this file with torch.load / pickle.load may execute code.`,
        matched: hits.slice(0, 5).join(', '),
        confidence: 'high',
        cwe: 'CWE-502',
        owasp: 'ASI04',
        fix: 'Do not load this file. Re-source the model from a trusted publisher and verify checksums. Convert to SafeTensors before reuse.',
      }));
    } else if (hasReduce && hasGlobal) {
      findings.push(createFinding({
        evidenceTier: 'proven',
        file: filePath,
        line: 0,
        severity: 'medium',
        category: 'llm',
        rule: 'MODEL_FILE_PICKLE_REDUCE',
        title: 'Pickle artifact contains REDUCE opcodes',
        description: 'Pickle stream contains GLOBAL + REDUCE opcodes — typical for callable invocations during unpickling. Without a known-good source, this is the same shape malicious pickles use.',
        matched: 'pickle GLOBAL + REDUCE opcodes present',
        confidence: 'medium',
        cwe: 'CWE-502',
        owasp: 'ASI04',
        fix: 'Verify the artifact origin and checksum, or scan with a dedicated pickle scanner (picklescan / modelscan) before loading.',
      }));
    }

    return findings;
  }

  _informational(filePath, relPath, label, description) {
    return createFinding({
      evidenceTier: 'proven',
      file: filePath,
      line: 0,
      severity: 'low',
      category: 'llm',
      rule: `MODEL_FILE_${label.toUpperCase()}`,
      title: `Model artifact detected (${label})`,
      description,
      matched: relPath,
      confidence: 'high',
      owasp: 'ASI04',
      fix: 'Document the model origin and license. Pin a checksum in your repo so future loads can be verified.',
    });
  }

  _findModelCardPath(dir) {
    const candidates = ['MODEL_CARD.md', 'model_card.md', 'modelcard.md', 'MODELCARD.md', 'README.md', 'README'];
    for (const name of candidates) {
      const p = path.join(dir, name);
      try {
        if (fs.existsSync(p)) return p;
      } catch { /* ignore */ }
    }
    return null;
  }

  _hasModelCard(dir) {
    return Boolean(this._findModelCardPath(dir));
  }

  _missingCardSections(cardPath) {
    const text = this.readFile(cardPath);
    if (text === null) return [];
    const checks = [
      { label: 'license', re: /\blicense\b/i },
      { label: 'intended use', re: /\b(?:intended[\s_-]?use|use[\s_-]?cases?|purpose)\b/i },
      { label: 'training data', re: /\b(?:training[\s_-]?data|dataset|corpus|provenance)\b/i },
      { label: 'limitations & risks', re: /\b(?:limitations?|bias|risks?|safety)\b/i },
      { label: 'base model / source', re: /\b(?:base[\s_-]?model|source|origin|fine[\s_-]?tuned?(?:[\s_-]?from|[\s_-]?on)|pretrained[\s_-]?from)\b/i },
      { label: 'evaluation metrics', re: /\b(?:evaluation|eval[\s_-]?metrics?|benchmarks?|accuracy|perplexity)\b/i },
    ];
    return checks.filter(c => !c.re.test(text)).map(c => c.label);
  }
}

export default ModelFileScanner;
