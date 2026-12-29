/**
 * Intel orchestrator.
 *
 * Public API:
 *   await runUpdate({ onProgress, sources, force })  → MergedReport
 *   loadMerged()                                     → cached merged threat-intel.json
 *   isStale(maxAgeMs)                                → boolean
 *   listSources()                                    → [{ name, tier, description, envKey? }]
 *
 * Cache layout under ~/.praxis/:
 *   intel/<source>.json            per-source TTL'd raw payload
 *   threat-intel.json              merged feed (replaces the legacy seed cache)
 *   intel-meta.json                last update summary
 */

import fs from 'fs';
import path from 'path';
import os from 'os';
import { fileURLToPath } from 'url';

import * as cache from './cache.js';
import { mergeIntel, serialize } from './merge.js';

import * as osv from './sources/osv.js';
import * as kev from './sources/kev.js';
import * as epss from './sources/epss.js';
import * as nvd from './sources/nvd.js';
import * as ghsa from './sources/ghsa.js';
import * as gitleaks from './sources/gitleaks.js';
import * as snyk from './sources/snyk.js';
import * as socket from './sources/socket.js';
import * as gitguardian from './sources/gitguardian.js';
import * as sonatype from './sources/sonatype.js';
import * as phylum from './sources/phylum.js';
import * as threatpack from './sources/threatpack.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SEED_PATH = path.resolve(__dirname, '..', '..', 'data', 'threat-intel.json');

// Lazy — resolve at call time so HOME overrides (e.g. in tests) take effect.
const mergedPath = () => path.join(os.homedir(), '.praxis', 'threat-intel.json');
const metaPath = () => path.join(os.homedir(), '.praxis', 'intel-meta.json');

const ALL_SOURCES = [
  osv, ghsa, kev, epss, nvd, gitleaks, threatpack,  // free / core
  snyk, socket, gitguardian, sonatype, phylum,       // optional / paid
];

export function listSources() {
  return ALL_SOURCES.map(s => ({
    name: s.name,
    tier: s.tier,
    description: s.description,
    envKey: s.envKey || null,
  }));
}

/**
 * Run an update across all sources in parallel.
 *
 * @param {object} options
 * @param {(evt: {source, status, message?}) => void} [options.onProgress]
 * @param {string[]} [options.sources]   limit to a subset
 * @param {boolean} [options.force]      ignore TTL on per-source caches
 */
export async function runUpdate(options = {}) {
  const { onProgress = () => {}, sources, force = false } = options;
  const targets = sources
    ? ALL_SOURCES.filter(s => sources.includes(s.name))
    : ALL_SOURCES;

  // First pass: parallel fetch of everything except NVD (NVD needs the
  // CVE list from the others to know what to enrich).
  const firstPass = targets.filter(s => s.name !== 'nvd');
  const firstResults = await Promise.all(
    firstPass.map(s => runOne(s, { force, onProgress }))
  );

  // Second pass: NVD enrichment, using CVEs we just collected.
  let nvdResult = null;
  if (targets.some(s => s.name === 'nvd')) {
    const cveList = collectCves(firstResults);
    nvdResult = await runOne(nvd, { force, onProgress, args: { cveList } });
  }

  const allResults = nvdResult ? [...firstResults, nvdResult] : firstResults;

  // Merge into the unified feed. Start from the existing feed when present
  // so subset updates (--only) don't wipe data owned by other sources.
  let seed = loadSeed();
  try {
    const existing = loadMerged();
    if (existing && typeof existing === 'object') seed = existing;
  } catch { /* corrupt feed — rebuild from bundled seed */ }
  const merged = mergeIntel(seed, allResults);
  const out = serialize(merged);

  ensureHomeDir();
  fs.writeFileSync(mergedPath(), JSON.stringify(out, null, 2));

  const meta = {
    updatedAt: new Date().toISOString(),
    version: out.version,
    sources: out.sources,
  };
  fs.writeFileSync(metaPath(), JSON.stringify(meta, null, 2));

  return { merged: out, meta, results: allResults };
}

async function runOne(source, { force, onProgress, args = {} }) {
  onProgress({ source: source.name, status: 'start' });

  // Cache hit? (An incomplete checkpoint payload is never "fresh" — it
  // only serves as resume state for the next fetch.)
  const cached = cache.read(source.name);
  if (!force && cached && cache.isFresh(cached) && cached.payload?.complete !== false) {
    onProgress({ source: source.name, status: 'cached' });
    return {
      name: source.name,
      ok: true,
      payload: cached.payload,
      fetchedAt: cached.fetchedAt,
      fromCache: true,
      skipped: cached.payload?.skipped === true,
    };
  }

  try {
    // NVD enrichment is a long sequential crawl: resume from any previous
    // partial checkpoint, persist periodic checkpoints (short TTL so they
    // never masquerade as a complete fresh payload), and surface progress.
    let fetchArgs = args;
    if (source.name === 'nvd') {
      fetchArgs = {
        ...args,
        existingDetails: cached?.payload?.details || {},
        onCheckpoint: (checkpoint) => {
          try { cache.write(source.name, checkpoint, 60_000); } catch { /* checkpoint is best-effort */ }
        },
        onProgress: (p) => onProgress({ source: source.name, status: 'progress', message: `enriching CVE details ${p.fetched}/${p.total}` }),
      };
    }
    const payload = await source.fetchAll(fetchArgs);
    if (payload && payload.skipped) {
      // Optional source declined (env var unset, etc.) — record but don't fail.
      cache.write(source.name, payload, source.TTL || 60_000);
      onProgress({ source: source.name, status: 'skipped', message: payload.reason });
      return {
        name: source.name,
        ok: true,
        skipped: true,
        payload,
        fetchedAt: new Date().toISOString(),
      };
    }
    if (payload && payload.complete === false) {
      // Partial (e.g. NVD time-box): short TTL so it never masquerades as a
      // fresh complete payload; resume state is still read next run.
      cache.write(source.name, payload, 60_000);
      onProgress({ source: source.name, status: 'partial', message: `enriched ${payload.fetchedCount}/${payload.requestedCount} (partial — re-run intel update to resume)` });
    } else {
      cache.write(source.name, payload, source.TTL || 60_000);
      onProgress({ source: source.name, status: 'ok' });
    }
    return {
      name: source.name,
      ok: true,
      payload,
      fetchedAt: new Date().toISOString(),
      fromCache: false,
    };
  } catch (err) {
    onProgress({ source: source.name, status: 'error', message: err.message });
    // Fall back to whatever's in the cache, even if stale, so a transient
    // outage doesn't blow away our data.
    if (cached) {
      return {
        name: source.name,
        ok: true,
        payload: cached.payload,
        fetchedAt: cached.fetchedAt,
        fromCache: true,
        stale: true,
        error: err.message,
      };
    }
    return {
      name: source.name,
      ok: false,
      error: err.message,
    };
  }
}

export function collectCves(results) {
  // Priority order matters: the NVD pass is capped, so exploited CVEs
  // (KEV) and curated advisories (GHSA) must come before bulk OSV records
  // or they are crowded out of the enrichment set entirely.
  const cves = new Set();
  const byName = new Map(
    results.filter(r => r.ok && !r.skipped).map(r => [r.name, r.payload]),
  );
  for (const e of byName.get('kev')?.entries || []) {
    if (e.cve) cves.add(e.cve);
  }
  for (const a of byName.get('ghsa')?.advisories || []) {
    if (a.cveId) cves.add(a.cveId);
  }
  for (const rec of byName.get('osv')?.records || []) {
    for (const c of rec.cves || []) cves.add(c);
  }
  return [...cves];
}

function loadSeed() {
  try {
    return JSON.parse(fs.readFileSync(SEED_PATH, 'utf-8'));
  } catch {
    return { version: '1.0.0' };
  }
}

function ensureHomeDir() {
  const dir = path.dirname(mergedPath());
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

export function loadMerged() {
  try {
    const p = mergedPath();
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf-8'));
  } catch { /* fall through */ }
  return null;
}

export function loadMeta() {
  try {
    const p = metaPath();
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf-8'));
  } catch { /* fall through */ }
  return null;
}

export function isStale(maxAgeMs) {
  const meta = loadMeta();
  if (!meta || !meta.updatedAt) return true;
  return Date.now() - new Date(meta.updatedAt).getTime() > maxAgeMs;
}

export const PATHS = {
  get MERGED_PATH() { return mergedPath(); },
  get META_PATH() { return metaPath(); },
  SEED_PATH,
};
export const sources = { osv, ghsa, kev, epss, nvd, gitleaks, threatpack, snyk, socket, gitguardian, sonatype, phylum };
