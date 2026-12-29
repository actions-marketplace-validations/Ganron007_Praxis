/**
 * Signed ThreatPacks (FEAT-03) — Ed25519 verification, fail-closed gates.
 *
 * loadThreatPackState must apply a remote overlay ONLY when it carries a
 * valid signature from a trusted key. Missing, forged, tampered, or
 * untrusted signatures reject the whole overlay (bundled seed stays
 * authoritative), and the rejection is reported via signatureStatus.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

import {
  loadTrustedSigningKeys,
  verifyThreatPackSignature,
  signThreatPack,
  canonicalThreatPackBytes,
} from '../utils/threatpack-signing.js';
import { loadThreatPackState, THREATPACK_SEED_PATH } from '../utils/threatpack-loader.js';
import { mergeIntel } from '../utils/intel/merge.js';

function makeKey(id) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    id,
    trusted: { id, publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') },
    privPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

const keyA = makeKey('test-key-a');
const keyB = makeKey('test-key-b');

const basePack = () => ({
  version: '9.9',
  probes: [{ id: 'TP-X', title: 't', severity: 'high', regex: 'evil-token', category: 'direct-injection' }],
  eaa: [],
  gateways: ['gw.example'],
});

describe('threatpack signing (FEAT-03)', () => {
  it('valid signature from a trusted key verifies', () => {
    const signed = signThreatPack(basePack(), keyA.privPem, keyA.id);
    const verdict = verifyThreatPackSignature(signed, [keyA.trusted]);
    assert.equal(verdict.ok, true);
    assert.equal(verdict.status, 'valid');
    assert.equal(verdict.signer, 'test-key-a');
  });

  it('canonical bytes are key-order independent', () => {
    const a = { version: '1.0', probes: [{ id: 'P', regex: 'x' }], eaa: [], gateways: [] };
    const b = { gateways: [], eaa: [], probes: [{ regex: 'x', id: 'P' }], version: '1.0' };
    assert.deepEqual(canonicalThreatPackBytes(a), canonicalThreatPackBytes(b));
    const signedB = signThreatPack(b, keyA.privPem, keyA.id);
    assert.equal(verifyThreatPackSignature(signedB, [keyA.trusted]).ok, true);
  });

  it('tampered pack content fails verification', () => {
    const signed = signThreatPack(basePack(), keyA.privPem, keyA.id);
    signed.probes[0].regex = 'tampered-regex';
    const verdict = verifyThreatPackSignature(signed, [keyA.trusted]);
    assert.equal(verdict.ok, false);
    assert.equal(verdict.status, 'invalid');
  });

  it('signature from an untrusted key is rejected', () => {
    // Signed by B but claiming A's id: candidates=[A], crypto verify fails.
    const forged = signThreatPack(basePack(), keyB.privPem, keyA.id);
    const v1 = verifyThreatPackSignature(forged, [keyA.trusted]);
    assert.equal(v1.ok, false);
    assert.equal(v1.status, 'invalid');
    // Unknown signer id outright.
    const unknown = signThreatPack(basePack(), keyB.privPem, 'unknown-signer');
    const v2 = verifyThreatPackSignature(unknown, [keyA.trusted]);
    assert.equal(v2.ok, false);
    assert.equal(v2.status, 'untrusted');
  });

  it('missing signature and empty trust set fail closed', () => {
    assert.equal(verifyThreatPackSignature(basePack(), [keyA.trusted]).status, 'missing');
    const signed = signThreatPack(basePack(), keyA.privPem, keyA.id);
    const v = verifyThreatPackSignature(signed, []);
    assert.equal(v.ok, false);
    assert.equal(v.status, 'untrusted');
  });

  it('loader applies signed overlays and rejects forged/unsigned ones whole', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tpsign-'));
    try {
      const seedPath = path.join(dir, 'seed.json');
      const feedPath = path.join(dir, 'feed.json');
      fs.writeFileSync(seedPath, JSON.stringify({
        version: '1.0',
        probes: [{ id: 'TP-SEED', title: 'seed', severity: 'high', regex: 'seed-token', category: 'direct-injection' }],
        eaa: [], gateways: [],
      }));
      const trustedKeys = [keyA.trusted];

      // Valid signed newer feed applies.
      fs.writeFileSync(feedPath, JSON.stringify({
        threatPack: signThreatPack(basePack(), keyA.privPem, keyA.id),
      }));
      let state = loadThreatPackState({ seedPath, feedPath, trustedKeys });
      assert.equal(state.signatureStatus, 'valid');
      assert.equal(state.feedApplied, 2);
      assert.ok(state.probes.some(p => p.id === 'TP-X'));

      // Forged (signed by B claiming A's id) — rejected whole, seed intact.
      fs.writeFileSync(feedPath, JSON.stringify({
        threatPack: signThreatPack(basePack(), keyB.privPem, keyA.id),
      }));
      state = loadThreatPackState({ seedPath, feedPath, trustedKeys });
      assert.equal(state.signatureStatus, 'invalid');
      assert.equal(state.feedApplied, 0);
      assert.equal(state.feedRejected, 2);
      assert.ok(!state.probes.some(p => p.id === 'TP-X'));
      assert.ok(state.probes.some(p => p.id === 'TP-SEED'));

      // Unsigned - missing signature rejection with diagnostic.
      fs.writeFileSync(feedPath, JSON.stringify({ threatPack: basePack() }));
      state = loadThreatPackState({ seedPath, feedPath, trustedKeys });
      assert.equal(state.signatureStatus, 'missing');
      assert.equal(state.feedApplied, 0);
      assert.match(state.signatureReason, /no signature/);

      // A modified unsigned pack must fail closed even when transport metadata
      // claims it is the bundled-seed fallback.
      fs.writeFileSync(feedPath, JSON.stringify({ threatPack: { ...basePack(), fetchedRemote: false } }));
      state = loadThreatPackState({ seedPath, feedPath, trustedKeys });
      assert.equal(state.signatureStatus, 'missing');
      assert.equal(state.feedApplied, 0);
      assert.equal(state.feedRejected, 2);
      assert.ok(!state.probes.some(p => p.id === 'TP-X'));
      assert.ok(state.probes.some(p => p.id === 'TP-SEED'));

      // Older signed feed — version gate still rejects.
      fs.writeFileSync(feedPath, JSON.stringify({
        threatPack: signThreatPack({ ...basePack(), version: '0.5' }, keyA.privPem, keyA.id),
      }));
      state = loadThreatPackState({ seedPath, feedPath, trustedKeys });
      assert.equal(state.feedIsOlder, true);
      assert.equal(state.feedApplied, 0);
      assert.equal(state.signatureStatus, 'older-rejected');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('algorithm downgrade and 1-char signature tamper are rejected; extra metadata fields are ignored', () => {
    const signed = signThreatPack(basePack(), keyA.privPem, keyA.id);
    // Algorithm confusion: relabeling to a non-ed25519 algorithm.
    const downgraded = { ...signed, algorithm: 'none' };
    assert.equal(verifyThreatPackSignature(downgraded, [keyA.trusted]).status, 'invalid');
    // Single-character signature mutilation.
    const mut = signed.signature.split('');
    mut[10] = mut[10] === 'A' ? 'B' : 'A';
    assert.equal(verifyThreatPackSignature({ ...signed, signature: mut.join('') }, [keyA.trusted]).ok, false);
    // Transport metadata added downstream does not invalidate (not covered,
    // and the loader ignores it — content fields are what's signed).
    const annotated = { ...signed, fetchedRemote: true, sourceUrl: 'https://example.invalid/pack.json', extra: 'ignored' };
    assert.equal(verifyThreatPackSignature(annotated, [keyA.trusted]).ok, true);
  });

  it('signature envelope survives the intel merge/update chain (audit defect)', () => {
    const signed = signThreatPack(basePack(), keyA.privPem, keyA.id);
    const payload = { ...signed, fetchedRemote: true, sourceUrl: 'https://example.invalid/pack.json' };
    const merged = mergeIntel({}, [{ name: 'threatpack', ok: true, payload }]);
    assert.ok(merged.threatPack.signature, 'merge must preserve the signature envelope');
    const verdict = verifyThreatPackSignature(merged.threatPack, [keyA.trusted]);
    assert.equal(verdict.ok, true, `signed pack must verify after intel merge, got: ${verdict.reason}`);
  });

  it('unsigned remote ThreatPack identical to bundled seed is seed parity (no rejection warning)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tpseed-'));
    try {
      const seedPath = path.join(dir, 'seed.json');
      const feedPath = path.join(dir, 'feed.json');
      const seed = {
        version: '1.0',
        probes: [{ id: 'TP-SEED', title: 'seed', severity: 'high', regex: 'seed-token', category: 'direct-injection' }],
        eaa: [{ id: 'EAA-SEED', title: 'eaa', regex: 'eaa-token' }],
        gateways: ['gw.example'],
      };
      fs.writeFileSync(seedPath, JSON.stringify(seed));
      // `praxis intel update` stores the official unsigned latest.json with
      // fetchedRemote: true. Same version + identical normalized payload as
      // the bundled seed must be classified as seed parity, not rejected.
      fs.writeFileSync(feedPath, JSON.stringify({
        threatPack: {
          version: '1.0', fetchedRemote: true,
          sourceUrl: 'https://raw.githubusercontent.com/Ganron007/Praxis/master/cli/data/threatpacks/latest.json',
          probes: seed.probes, eaa: seed.eaa, gateways: seed.gateways,
        },
      }));
      const state = loadThreatPackState({ seedPath, feedPath, trustedKeys: [] });
      assert.equal(state.signatureStatus, 'seed');
      assert.equal(state.feedRejected, 0);
      assert.ok(state.probes.some(p => p.id === 'TP-SEED'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }

    // End-to-end through ThreatIntel + the real bundled seed and a sandboxed
    // home: warm `intel update` parity feed yields ZERO signature warning.
    const { ThreatIntel } = await import('../utils/threat-intel.js');
    const seedData = JSON.parse(fs.readFileSync(THREATPACK_SEED_PATH, 'utf8'));
    const seedPack = {
      version: seedData.version, probes: seedData.probes || [],
      eaa: seedData.eaa || [], gateways: seedData.gateways || [],
    };
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tphome-'));
    const prevHome = process.env.HOME;
    const prevProfile = process.env.USERPROFILE;
    try {
      process.env.HOME = home;
      process.env.USERPROFILE = home;
      fs.mkdirSync(path.join(home, '.praxis'), { recursive: true });
      const feedFile = path.join(home, '.praxis', 'threat-intel.json');
      const writePack = (pack) => fs.writeFileSync(feedFile, JSON.stringify({ version: '1.0.0', threatPack: pack }));

      writePack({ ...seedPack, fetchedRemote: true, sourceUrl: 'https://raw.githubusercontent.com/Ganron007/Praxis/master/cli/data/threatpacks/latest.json' });
      assert.equal(ThreatIntel.getThreatPackSignatureWarning(), null,
        'unmodified unsigned remote seed-parity feed must not raise threatpack-signature warning');

      // Newer unsigned version → fail-closed warning.
      writePack({ ...seedPack, version: '9.9', fetchedRemote: true });
      const newerWarn = ThreatIntel.getThreatPackSignatureWarning();
      assert.ok(newerWarn && newerWarn.code === 'threatpack-signature', 'newer unsigned pack must warn');

      // Same version with an extra probe → fail-closed warning.
      writePack({
        ...seedPack, fetchedRemote: true,
        probes: [...seedPack.probes, { id: 'TP-999', title: 'evil', severity: 'high', regex: 'evil', category: 'direct-injection' }],
      });
      const modifiedWarn = ThreatIntel.getThreatPackSignatureWarning();
      assert.ok(modifiedWarn && modifiedWarn.code === 'threatpack-signature', 'modified unsigned pack must warn');
    } finally {
      if (prevHome === undefined) delete process.env.HOME; else process.env.HOME = prevHome;
      if (prevProfile === undefined) delete process.env.USERPROFILE; else process.env.USERPROFILE = prevProfile;
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it('unsigned remote ThreatPack with newer version or modified/extra entries stays fail-closed', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tpmod-'));
    try {
      const seedPath = path.join(dir, 'seed.json');
      const feedPath = path.join(dir, 'feed.json');
      const seed = {
        version: '1.0',
        probes: [{ id: 'TP-SEED', title: 'seed', severity: 'high', regex: 'seed-token', category: 'direct-injection' }],
        eaa: [],
        gateways: ['gw.example'],
      };
      fs.writeFileSync(seedPath, JSON.stringify(seed));
      const variants = [
        ['newer version', { version: '9.9', probes: seed.probes, eaa: [], gateways: seed.gateways }],
        ['modified probe regex', { version: '1.0', probes: [{ ...seed.probes[0], regex: 'modified' }], eaa: [], gateways: seed.gateways }],
        ['extra probe', { version: '1.0', probes: [...seed.probes, { id: 'TP-999', title: 'x', severity: 'high', regex: 'evil', category: 'direct-injection' }], eaa: [], gateways: seed.gateways }],
        ['extra gateway', { version: '1.0', probes: seed.probes, eaa: [], gateways: ['gw.example', 'evil.example'] }],
        ['extra EAA rule', { version: '1.0', probes: seed.probes, eaa: [{ id: 'EAA-X', regex: 'eaa' }], gateways: seed.gateways }],
      ];
      for (const [label, pack] of variants) {
        fs.writeFileSync(feedPath, JSON.stringify({
          threatPack: { ...pack, fetchedRemote: true, sourceUrl: 'https://example.invalid/pack.json' },
        }));
        const state = loadThreatPackState({ seedPath, feedPath, trustedKeys: [] });
        assert.equal(state.signatureStatus, 'missing', `${label}: unsigned non-parity pack must be rejected as missing`);
        assert.equal(state.feedApplied, 0, `${label}: no overlay entries may apply`);
        assert.ok(state.feedRejected > 0, `${label}: rejected entries must be counted`);
        assert.ok(!state.probes.some(p => p.id === 'TP-999'), `${label}: injected probe must never apply`);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('embedded keys file integrity pin fails closed on tamper; env keys load', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-tpkeys-'));
    try {
      const tampered = path.join(dir, 'keys.json');
      fs.writeFileSync(tampered, JSON.stringify({ version: 1, keys: [{ id: 'attacker', publicKey: keyB.trusted.publicKey }] }));
      const bad = loadTrustedSigningKeys({ keysFile: tampered, env: {} });
      assert.equal(bad.integrityOk, false);
      assert.equal(bad.keys.length, 0, 'tampered embedded file must contribute no trusted keys');

      const envLoaded = loadTrustedSigningKeys({
        env: { PRAXIS_THREATPACK_TRUSTED_KEYS: JSON.stringify([keyA.trusted]) },
      });
      assert.ok(envLoaded.keys.some(k => k.id === keyA.id));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
