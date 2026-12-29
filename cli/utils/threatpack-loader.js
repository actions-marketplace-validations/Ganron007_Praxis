/**
 * Shared ThreatPack Loader & Compiler
 * ====================================
 *
 * Loads the bundled ThreatPack seed (`cli/data/threatpacks/latest.json`) and
 * overlays any newer/equal `~/.praxis/threat-intel.json` `threatPack` section
 * for probes, EAA rules, and AI gateway definitions.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { loadTrustedSigningKeys, verifyThreatPackSignature, canonicalJson } from './threatpack-signing.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const THREATPACK_SEED_PATH = path.resolve(__dirname, '..', 'data', 'threatpacks', 'latest.json');

const NESTED_QUANTIFIER = /\((?:[^()\\]|\\.)*[+*]\)[+*{]/;

function hasUnsafeQuantifiedGroup(body) {
  // Conservative structural checks for the ambiguity classes that defeat the
  // legacy textual guard: overlapping alternation branches and quantifiers
  // nested inside another quantified group.
  const group = /\((?:\?:)?([^()]*)\)\s*(?:\+|\*|\{\d+(?:,\d*)?\})/g;
  let match;
  while ((match = group.exec(body)) !== null) {
    const inner = match[1];
    if (inner.includes('|')) {
      const branches = inner.split('|').map(b => b.replace(/[?*]$/, '').trim());
      for (let i = 0; i < branches.length; i++) {
        for (let j = i + 1; j < branches.length; j++) {
          const a = branches[i];
          const b = branches[j];
          if (!a || !b) return true;
          if (a === b || a.startsWith(b) || b.startsWith(a)) return true;
        }
      }
    }
    if (/\.\s*[+*]/.test(inner)) return true;
  }
  return false;
}

export function readJsonSafe(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

export function compareVersions(a, b) {
  const pa = String(a).split('.').map(n => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map(n => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d;
  }
  return 0;
}

export function compileSafeProbeRegex(pattern) {
  let flags = 'g';
  let body = String(pattern || '');
  const m = body.match(/^\(\?([imsux]+)\)/);
  if (m) {
    for (const f of m[1]) if ('imsu'.includes(f) && !flags.includes(f)) flags += f;
    body = body.slice(m[0].length);
  }
  if (NESTED_QUANTIFIER.test(body) || hasUnsafeQuantifiedGroup(body)) {
    throw new Error('ReDoS-unsafe probe regex (nested/ambiguous quantifiers)');
  }
  const regex = new RegExp(body, flags);
  try {
    if (regex.test('')) throw new Error('ReDoS-unsafe probe regex (matches empty string)');
  } finally {
    regex.lastIndex = 0;
  }
  return regex;
}

/**
 * Load version-gated ThreatPack overlays (`probes`, `eaa`, `gateways`).
 */
export function loadThreatPackState({ seedPath = THREATPACK_SEED_PATH, feedPath, trustedKeys } = {}) {
  const resolvedFeedPath = feedPath || path.join(os.homedir(), '.praxis', 'threat-intel.json');
  const seed = readJsonSafe(seedPath) || {};
  const seedVersion = seed.version || null;
  const feed = readJsonSafe(resolvedFeedPath);
  const pack = feed?.threatPack || null;
  const feedVersion = pack?.version || null;
  const feedIsOlder = Boolean(seedVersion && feedVersion && compareVersions(feedVersion, seedVersion) < 0);

  const probes = [...(seed.probes || [])];
  const eaa = [...(seed.eaa || [])];
  const gateways = [...(seed.gateways || [])];

  let feedApplied = 0;
  let feedRejected = 0;

  // FEAT-03: remote overlays must carry a valid Ed25519 signature from a
  // trusted key. Fail-closed: missing/invalid/untrusted signatures reject
  // the whole overlay and the bundled seed stays authoritative. The
  // version gate runs first (an older pack is rejected regardless), then
  // signature verification gates application.
  let signatureStatus = 'none';
  let signatureReason = null;
  let signer = null;
  let signatureOk = false;
  // Seed parity: the official unsigned latest.json fetched by `praxis intel
  // update` is identical to the bundled seed (same version AND the exact same
  // normalized probes/eaa/gateways payload). Applying it is a no-op, so it
  // must not raise a permanent fail-closed rejection warning on every scan.
  // Any newer version, any added/modified/removed entry, or a signed-but-bad
  // pack still falls through to strict Ed25519 verification below.
  const normalizedPayload = (p) => canonicalJson({
    probes: p?.probes ?? [],
    eaa: p?.eaa ?? [],
    gateways: p?.gateways ?? [],
  });
  const matchesBundledSeed = Boolean(
    pack && !feedIsOlder && !pack.signature
    && feedVersion && seedVersion
    && compareVersions(feedVersion, seedVersion) === 0
    && normalizedPayload(pack) === normalizedPayload(seed)
  );
  if (matchesBundledSeed) {
    signatureStatus = 'seed';
    signatureReason = 'unsigned feed matches bundled seed';
    signatureOk = true;
  } else if (pack && !feedIsOlder) {
    const keys = trustedKeys ?? loadTrustedSigningKeys().keys;
    const verdict = verifyThreatPackSignature(pack, keys);
    signatureStatus = verdict.status;
    signatureReason = verdict.reason;
    signer = verdict.signer || null;
    signatureOk = verdict.ok === true;
  } else if (pack && feedIsOlder) {
    signatureStatus = 'older-rejected';
    signatureReason = `feed version ${feedVersion} is older than bundled seed ${seedVersion}`;
  }

  if (pack && !feedIsOlder && signatureOk) {
    for (const p of pack.probes || []) {
      const idx = probes.findIndex(x => x.id === p.id);
      if (idx >= 0) probes[idx] = p;
      else probes.push(p);
      feedApplied++;
    }
    for (const e of pack.eaa || []) {
      const key = e.id || e.rule;
      const idx = key ? eaa.findIndex(x => (x.id || x.rule) === key) : -1;
      if (idx >= 0) eaa[idx] = e;
      else eaa.push(e);
      feedApplied++;
    }
    for (const g of pack.gateways || []) {
      const key = typeof g === 'string' ? g : (g.id || g.rule || g.domain);
      const idx = key
        ? gateways.findIndex(x => (typeof x === 'string' ? x : (x.id || x.rule || x.domain)) === key)
        : -1;
      if (idx >= 0) gateways[idx] = g;
      else gateways.push(g);
      feedApplied++;
    }
  } else if (pack) {
    // Rejected by the version gate OR the signature gate — count every
    // withheld entry so diagnostics never under-report a rejection.
    feedRejected = (pack.probes?.length || 0) + (pack.eaa?.length || 0) + (pack.gateways?.length || 0);
  }

  return {
    seedVersion,
    feedVersion,
    feedIsOlder,
    feedApplied,
    feedRejected,
    signatureStatus,
    signatureReason,
    signatureOk,
    signer,
    probes,
    eaa,
    gateways,
  };
}
