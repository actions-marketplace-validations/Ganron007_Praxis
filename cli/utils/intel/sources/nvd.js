/**
 * NVD 2.0 — National Vulnerability Database (NIST).
 * https://services.nvd.nist.gov/rest/json/cves/2.0
 *
 * Used for on-demand CVE detail enrichment, not bulk download.
 * Bulk would be 250k+ entries; we let the merger pull only the CVEs that
 * also appear in OSV/GHSA/KEV. With NVD_API_KEY set, rate limit lifts to
 * 50 req / 30s; otherwise 5 req / 30s.
 */

import { fetchJson } from '../http.js';

const BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7d (CVE descriptions don't change often)

export const name = 'nvd';
export const tier = 'core';
export const description = 'NVD 2.0 — CVE detail enrichment (NIST)';

/**
 * Bulk cache build: enrich a list of CVE IDs (typically pulled from KEV +
 * GHSA + OSV during merge, in that priority order). Returns
 * { details: { CVE-YYYY-NNNN: {...} }, complete: true, ... }.
 *
 * Respects NVD's 6 req / 30s no-key limit (we sleep 6s between requests).
 * With NVD_API_KEY in env, drops to 600ms. Without a key the capped crawl
 * takes a long time, so callers may seed `existingDetails` to resume an
 * interrupted run and receive `onProgress` / `onCheckpoint` callbacks —
 * checkpoints carry `complete: false` and must not be treated as fresh.
 */
export async function fetchAll({ cveList = [], existingDetails = {}, onProgress, onCheckpoint, delayMs: delayOverride, maxEnrichMs } = {}) {
  const apiKey = process.env.NVD_API_KEY;
  const delayMs = delayOverride ?? (apiKey ? 600 : 6000);
  const headers = apiKey ? { apiKey } : {};
  // Wall-clock budget: the uncapped no-key crawl takes ~1h for 500 CVEs,
  // which reads as a hang to a first-time user. Stop at the budget and
  // return a resumable partial (checkpoints carry what was fetched).
  const budgetMs = maxEnrichMs ?? 240000;
  const deadline = Date.now() + budgetMs;

  // Cap to avoid an unbounded job. Caller orders the list by priority
  // (KEV-exploited first) so the cap keeps the highest-value CVEs.
  const targets = cveList.slice(0, 500);

  // Resume support: details fetched by an interrupted earlier run are
  // reused instead of re-requested (each request costs a rate-limit slot).
  const details = {};
  for (const cve of targets) {
    if (existingDetails[cve]) details[cve] = existingDetails[cve];
  }

  let lastError = null;
  let completed = 0;
  const snapshot = (complete) => ({
    fetchedCount: Object.keys(details).length,
    requestedCount: targets.length,
    apiKeyUsed: !!apiKey,
    lastError,
    complete,
    details: { ...details },
  });

  let timeBoxed = false;
  for (const cve of targets) {
    if (Date.now() > deadline && targets.length - Object.keys(details).length > 0) {
      timeBoxed = true;
      lastError = `enrichment time-boxed after ${Math.round(budgetMs / 1000)}s (${Object.keys(details).length}/${targets.length} enriched; re-run intel update to resume)`;
      break;
    }
    completed++;
    if (!details[cve]) {
      try {
        const res = await fetchJson(`${BASE}?cveId=${encodeURIComponent(cve)}`, { headers });
        const item = res.vulnerabilities?.[0]?.cve;
        if (item) {
          details[cve] = {
            id: item.id,
            published: item.published,
            lastModified: item.lastModified,
            descriptions: (item.descriptions || []).filter(d => d.lang === 'en').map(d => d.value),
            cvss: extractCvss(item.metrics),
            references: (item.references || []).slice(0, 5).map(r => r.url),
            weaknesses: (item.weaknesses || []).flatMap(w => (w.description || []).map(d => d.value)),
          };
        }
      } catch (err) {
        lastError = err.message;
      }
      await sleep(delayMs);
    }
    // The no-key crawl takes minutes-to-an-hour; report progress and let
    // the caller checkpoint partial results so an interrupted run keeps
    // what it fetched instead of restarting (or appearing hung).
    if (onProgress && completed % 10 === 0) onProgress({ fetched: completed, total: targets.length });
    if (onCheckpoint && completed % 50 === 0) onCheckpoint(snapshot(false));
  }

  return snapshot(!timeBoxed);
}

function extractCvss(metrics) {
  if (!metrics) return null;
  const v31 = metrics.cvssMetricV31?.[0]?.cvssData;
  const v40 = metrics.cvssMetricV40?.[0]?.cvssData;
  const data = v40 || v31;
  if (!data) return null;
  return {
    version: data.version,
    score: data.baseScore,
    severity: data.baseSeverity?.toLowerCase(),
    vector: data.vectorString,
  };
}

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

export const TTL = TTL_MS;
