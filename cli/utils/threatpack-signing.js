/**
 * Signed ThreatPacks (FEAT-03) — Ed25519 verification for remote overlays.
 * ======================================================================
 *
 * Trust model (mirrors cli/utils/mcp-trust.js):
 *   - Trusted public keys live in cli/data/trusted-signing-keys.json,
 *     integrity-pinned by an embedded SHA-256 below. A tampered keys file
 *     fails closed: no key is trusted.
 *   - Operators may add keys at runtime via PRAXIS_THREATPACK_TRUSTED_KEYS
 *     (JSON array of {"id","publicKey"}) — env is operator-controlled, same
 *     trust level as the binary itself, so it is not hash-pinned.
 *   - A remote ThreatPack overlay is applied ONLY when it carries a valid
 *     Ed25519 signature from a trusted key over the canonical pack bytes.
 *     Missing, malformed, forged, or untrusted signatures reject the whole
 *     overlay (fail-closed) and the bundled seed remains in effect.
 *
 * The bundled seed (cli/data/threatpacks/latest.json) ships inside the
 * reviewed tarball and needs no signature. Sign new packs offline with
 * scripts/sign-threatpack.mjs; see docs/THREAT_INTEL.md for provisioning
 * and rotation.
 */

import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const TRUSTED_KEYS_PATH = path.join(__dirname, '..', 'data', 'trusted-signing-keys.json');

// SHA-256 of trusted-signing-keys.json at curation time. If the file
// changes (a signing key is provisioned/rotated), update this constant together.
export const EXPECTED_KEYS_SHA256 = '5CFF4FB016C787CC89814C735CA9BD93EBA3882A8C25AF9040122EABF1F9B93D';

// Signature envelope fields are excluded from signing by construction:
// canonicalThreatPackBytes projects only the four content fields.

/** Deterministic JSON: object keys sorted recursively, arrays preserved. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

/**
 * Canonical bytes that signatures cover: exactly the four content
 * fields the loader consumes {version, probes, eaa, gateways}. Transport
 * metadata added downstream (fetchedRemote, sourceUrl) and the signature
 * envelope itself are excluded by construction — a signer signs content,
 * the pipeline may annotate around it, and the loader ignores everything
 * outside these fields, so no smuggling surface exists (audit fix).
 */
export function canonicalThreatPackBytes(pack) {
  const body = {
    version: pack?.version ?? null,
    probes: pack?.probes ?? [],
    eaa: pack?.eaa ?? [],
    gateways: pack?.gateways ?? [],
  };
  return Buffer.from(canonicalJson(body), 'utf8');
}

/**
 * Sign a pack object in place (adds signature/signedBy/algorithm).
 * Used by scripts/sign-threatpack.mjs and tests; never shipped keys.
 */
export function signThreatPack(pack, privateKeyPem, keyId) {
  const sig = crypto.sign(null, canonicalThreatPackBytes(pack), privateKeyPem);
  return {
    ...pack,
    algorithm: 'ed25519',
    signedBy: keyId,
    signature: sig.toString('base64'),
  };
}

/**
 * Load trusted signing keys: embedded file (hash-pinned) plus optional
 * env-provided keys. Returns { keys: [{id, publicKey}], integrityOk, source }.
 * A tampered embedded file contributes NO keys (fail-closed).
 */
export function loadTrustedSigningKeys({ keysFile = TRUSTED_KEYS_PATH, env = process.env } = {}) {
  const keys = [];
  let integrityOk;
  try {
    const raw = fs.readFileSync(keysFile, 'utf8');
    const hash = crypto.createHash('sha256').update(raw).digest('hex').toUpperCase();
    integrityOk = hash === EXPECTED_KEYS_SHA256;
    if (integrityOk) {
      const data = JSON.parse(raw);
      for (const entry of data.keys || []) {
        if (entry && entry.id && entry.publicKey) keys.push({ id: String(entry.id), publicKey: String(entry.publicKey) });
      }
    }
  } catch { integrityOk = false; }

  let envKeys = 0;
  const rawEnv = env.PRAXIS_THREATPACK_TRUSTED_KEYS;
  if (rawEnv) {
    try {
      const parsed = JSON.parse(rawEnv);
      if (Array.isArray(parsed)) {
        for (const entry of parsed) {
          if (entry && entry.id && entry.publicKey) {
            keys.push({ id: String(entry.id), publicKey: String(entry.publicKey) });
            envKeys++;
          }
        }
      }
    } catch { /* malformed env override contributes no keys */ }
  }

  return { keys, integrityOk, source: envKeys > 0 ? 'embedded+env' : 'embedded' };
}

function importPublicKey(base64Spki) {
  return crypto.createPublicKey({ key: Buffer.from(String(base64Spki), 'base64'), format: 'der', type: 'spki' });
}

/**
 * Verify a pack's Ed25519 signature against trusted keys.
 * Returns { ok, status: 'valid'|'missing'|'invalid'|'untrusted', reason, signer }.
 */
export function verifyThreatPackSignature(pack, trustedKeys) {
  if (!pack || typeof pack !== 'object') return { ok: false, status: 'missing', reason: 'no threat pack present' };
  const signatureB64 = pack.signature;
  if (!signatureB64 || typeof signatureB64 !== 'string') {
    return { ok: false, status: 'missing', reason: 'threat pack carries no signature' };
  }
  if (pack.algorithm && pack.algorithm !== 'ed25519') {
    return { ok: false, status: 'invalid', reason: `unsupported signature algorithm: ${pack.algorithm}` };
  }
  const keys = Array.isArray(trustedKeys) ? trustedKeys : [];
  if (keys.length === 0) {
    return { ok: false, status: 'untrusted', reason: 'no trusted signing keys configured (embedded set empty and no env keys)' };
  }
  let signature;
  try { signature = Buffer.from(signatureB64, 'base64'); } catch {
    return { ok: false, status: 'invalid', reason: 'signature is not valid base64' };
  }
  const candidates = pack.signedBy
    ? keys.filter(k => k.id === pack.signedBy)
    : keys;
  if (pack.signedBy && candidates.length === 0) {
    return { ok: false, status: 'untrusted', reason: `signer "${pack.signedBy}" is not a trusted key` };
  }
  const bytes = canonicalThreatPackBytes(pack);
  for (const key of candidates) {
    try {
      if (crypto.verify(null, bytes, importPublicKey(key.publicKey), signature)) {
        return { ok: true, status: 'valid', reason: `signature valid (key ${key.id})`, signer: key.id };
      }
    } catch { /* unusable key material — try next */ }
  }
  return { ok: false, status: 'invalid', reason: 'signature does not match pack contents under any trusted key' };
}
