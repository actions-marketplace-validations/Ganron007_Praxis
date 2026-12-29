#!/usr/bin/env node
/**
 * Sign a ThreatPack JSON for publication (FEAT-03 maintainer tool).
 *
 * Usage:
 *   node scripts/sign-threatpack.mjs <pack.json> --key <private-key.pem> --key-id <id> [--out <signed.json>]
 *
 * The private key never enters the repository: generate it offline
 * (see docs/THREAT_INTEL.md), keep it in the maintainer's key store, and
 * embed only the public key in cli/data/trusted-signing-keys.json
 * (updating the SHA-256 pin in cli/utils/threatpack-signing.js together
 * with the file). Output defaults to stdout; use --out for a file.
 */

import fs from 'node:fs';
import path from 'node:path';
import { signThreatPack } from '../cli/utils/threatpack-signing.js';

function fail(msg) {
  console.error(`sign-threatpack: ${msg}`);
  process.exit(1);
}

const argv = process.argv.slice(2);
const positional = [];
let keyPath = null;
let keyId = null;
let outPath = null;
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--key') keyPath = argv[++i];
  else if (a === '--key-id') keyId = argv[++i];
  else if (a === '--out') outPath = argv[++i];
  else if (a === '--help' || a === '-h') {
    console.log('Usage: node scripts/sign-threatpack.mjs <pack.json> --key <private-key.pem> --key-id <id> [--out <signed.json>]');
    process.exit(0);
  } else positional.push(a);
}

const packFile = positional[0];
if (!packFile) fail('missing <pack.json> argument (see --help)');
if (!keyPath) fail('missing --key <private-key.pem>');
if (!keyId) fail('missing --key-id <id>');

let pack;
try {
  pack = JSON.parse(fs.readFileSync(path.resolve(packFile), 'utf8'));
} catch (err) {
  fail(`cannot read pack JSON: ${err.message}`);
}
if (!pack || typeof pack !== 'object' || !Array.isArray(pack.probes)) {
  fail('pack must be an object with a probes array');
}
let privPem;
try {
  privPem = fs.readFileSync(path.resolve(keyPath), 'utf8');
} catch (err) {
  fail(`cannot read private key: ${err.message}`);
}

let signed;
try {
  signed = signThreatPack(pack, privPem, keyId);
} catch (err) {
  fail(`signing failed (wrong key type?): ${err.message}`);
}

const output = JSON.stringify(signed, null, 2) + '\n';
if (outPath) {
  fs.writeFileSync(outPath, output, 'utf8');
  console.error(`sign-threatpack: signed pack written to ${outPath} (signer: ${keyId})`);
} else {
  process.stdout.write(output);
}
