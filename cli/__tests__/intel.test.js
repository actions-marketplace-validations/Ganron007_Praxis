/**
 * Tests for the multi-source threat-intel module.
 *
 * No network calls — `fetch` is monkey-patched per test so we can validate
 * cache, merge, and source-parser behavior deterministically.
 */

import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';

// =============================================================================
// fetch mock harness
// =============================================================================

const realFetch = global.fetch;
let fetchHandlers = []; // [{ match: (url) => bool, response: () => Response }]

function mockFetch() {
  global.fetch = async (url, opts) => {
    for (const h of fetchHandlers) {
      if (h.match(url, opts)) return h.response(url, opts);
    }
    throw new Error(`unmocked fetch: ${url}`);
  };
}
function restoreFetch() {
  global.fetch = realFetch;
}
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

// Re-route ~/.praxis to a tmpdir so tests don't pollute the user's home.
let tmpHome;
function redirectHome() {
  tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-intel-test-'));
  process.env.HOME = tmpHome;
  process.env.USERPROFILE = tmpHome;
}
function restoreHome() {
  try { fs.rmSync(tmpHome, { recursive: true, force: true }); } catch { /* */ }
}

// =============================================================================
// cache.js
// =============================================================================

describe('intel cache', async () => {
  before(redirectHome);
  after(restoreHome);

  const cache = await import('../utils/intel/cache.js');

  it('writes and reads a payload', () => {
    cache.write('mock', { a: 1 }, 60_000);
    const entry = cache.read('mock');
    assert.equal(entry.payload.a, 1);
    assert.ok(entry.fetchedAt);
    assert.equal(entry.ttlMs, 60_000);
  });

  it('isFresh respects TTL', async () => {
    const entry = cache.write('mock-ttl', { x: 1 }, 50);
    assert.equal(cache.isFresh(entry), true);
    await new Promise(r => setTimeout(r, 70));
    assert.equal(cache.isFresh(cache.read('mock-ttl')), false);
  });

  it('returns null for missing source', () => {
    assert.equal(cache.read('does-not-exist'), null);
  });
});

// =============================================================================
// merge.js
// =============================================================================

describe('intel merge', async () => {
  const { mergeIntel, serialize } = await import('../utils/intel/merge.js');

  const seed = {
    version: '1.0.0',
    maliciousSkillHashes: [],
    compromisedMcpServers: [],
    maliciousConfigSignatures: [],
    knownVulnerableConfigs: [],
  };

  it('preserves existing nvdDetails on --only nvd merges (union, not replace)', () => {
    const withNvd = { ...seed, nvdDetails: { 'CVE-OLD-1': { id: 'CVE-OLD-1' } } };
    const merged = mergeIntel(withNvd, [{
      name: 'nvd', ok: true, fetchedAt: new Date().toISOString(),
      payload: { details: { 'CVE-NEW-1': { id: 'CVE-NEW-1' } }, fetchedCount: 1, requestedCount: 1, complete: true },
    }]);
    assert.ok(merged.nvdDetails['CVE-OLD-1'], 'previously enriched CVE must survive a subset update');
    assert.ok(merged.nvdDetails['CVE-NEW-1'], 'newly enriched CVE must be present');
  });

  it('bumps version and timestamps the merge', () => {
    const merged = mergeIntel(seed, []);
    assert.equal(merged.version, '1.0.1');
    assert.ok(new Date(merged.updated).getTime() > 0);
  });

  it('builds osvIndex and cveAdvisories from OSV records', () => {
    const merged = mergeIntel(seed, [{
      name: 'osv', ok: true, fetchedAt: new Date().toISOString(),
      payload: {
        records: [{
          id: 'GHSA-xxx', ecosystem: 'npm', package: 'foo',
          summary: 'Bad', severity: 'high', cves: ['CVE-2099-9999'],
          ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.5.0' }] }],
          references: [],
        }],
      },
    }]);
    assert.ok(merged.osvIndex['npm/foo']);
    assert.equal(merged.osvIndex['npm/foo'][0].package, 'foo');
    assert.equal(merged.cveAdvisories.length, 1);
    assert.equal(merged.cveAdvisories[0].cve, 'CVE-2099-9999');
  });

  it('flattens KEV and EPSS feeds', () => {
    const merged = mergeIntel(seed, [
      {
        name: 'kev', ok: true, fetchedAt: new Date().toISOString(),
        payload: { catalogVersion: '2026.04.01', entries: [{ cve: 'CVE-2099-1' }, { cve: 'CVE-2099-2' }] },
      },
      {
        name: 'epss', ok: true, fetchedAt: new Date().toISOString(),
        payload: { modelDate: '2026-04-01', scores: { 'CVE-2099-1': { score: 0.9, percentile: 0.99 } } },
      },
    ]);
    assert.deepEqual(merged.kevList, ['CVE-2099-1', 'CVE-2099-2']);
    assert.equal(merged.epssScores['CVE-2099-1'].score, 0.9);
  });

  it('records skipped sources without erroring', () => {
    const merged = mergeIntel(seed, [{
      name: 'snyk', ok: true, skipped: true,
      payload: { skipped: true, reason: 'SNYK_TOKEN not set' },
    }]);
    assert.equal(merged.sources.snyk.skipped, true);
    assert.equal(merged.sources.snyk.reason, 'SNYK_TOKEN not set');
  });

  it('strips internal seen-set on serialize', () => {
    const merged = mergeIntel(seed, [{
      name: 'osv', ok: true,
      payload: { records: [{ id: 'A', ecosystem: 'npm', package: 'x', cves: ['CVE-1'], ranges: [] }] },
    }]);
    const out = serialize(merged);
    assert.equal(out._cveAdvisorySeen, undefined);
  });
});

// =============================================================================
// OSV parser (normalize + version range)
// =============================================================================

describe('OSV source', async () => {
  before(() => { redirectHome(); mockFetch(); });
  after(() => { restoreHome(); restoreFetch(); });
  beforeEach(() => { fetchHandlers = []; });

  const osv = await import('../utils/intel/sources/osv.js');

  it('lookupLive returns normalized records', async () => {
    fetchHandlers.push({
      match: (url) => String(url).includes('osv.dev/v1/query'),
      response: () => jsonResponse({
        vulns: [{
          id: 'GHSA-aaa-bbb-ccc',
          summary: 'Critical RCE',
          aliases: ['CVE-2099-1234'],
          severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/9.8' }],
          affected: [{
            package: { name: 'foo', ecosystem: 'npm' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.5.0' }] }],
          }],
        }],
      }),
    });

    const recs = await osv.lookupLive('foo', '1.2.3', 'npm');
    assert.equal(recs.length, 1);
    assert.equal(recs[0].cves[0], 'CVE-2099-1234');
    assert.equal(recs[0].severity, 'critical');
    assert.equal(recs[0].package, 'foo');
  });

  it('falls back to database_specific.severity when no numeric score is appended', async () => {
    fetchHandlers.push({
      match: (url) => String(url).includes('osv.dev/v1/query'),
      response: () => jsonResponse({
        vulns: [{
          id: 'GHSA-aaa-bbb-ccc',
          summary: 'High RCE',
          aliases: ['CVE-2099-1234'],
          severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
          database_specific: { severity: 'HIGH' },
          affected: [{
            package: { name: 'foo', ecosystem: 'npm' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.5.0' }] }],
          }],
        }],
      }),
    });

    const recs = await osv.lookupLive('foo', '1.2.3', 'npm');
    assert.equal(recs.length, 1);
    assert.equal(recs[0].severity, 'high');
  });

  it('returns [] when fetch errors', async () => {
    fetchHandlers.push({
      match: () => true,
      response: () => { throw new Error('network'); },
    });
    const recs = await osv.lookupLive('foo', '1.0.0', 'npm');
    assert.deepEqual(recs, []);
  });
});

// =============================================================================
// ThreatIntel.lookupOsv (version range matching)
// =============================================================================

describe('ThreatIntel.lookupOsv', async () => {
  before(redirectHome);
  after(restoreHome);

  it('marks affected/non-affected by version', async () => {
    // Write a hand-crafted merged feed and verify range eval.
    const merged = {
      version: '1.0.1',
      osvIndex: {
        'npm/foo': [{
          id: 'X', ecosystem: 'npm', package: 'foo', cves: ['CVE-1'],
          severity: 'high', ranges: [
            { type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.5.0' }] },
          ],
        }],
      },
    };
    const merged_path = path.join(tmpHome, '.praxis', 'threat-intel.json');
    fs.mkdirSync(path.dirname(merged_path), { recursive: true });
    fs.writeFileSync(merged_path, JSON.stringify(merged));

    const { ThreatIntel } = await import('../utils/threat-intel.js');
    ThreatIntel._resetCache();

    const affected = ThreatIntel.lookupOsv('foo', '1.2.0', 'npm');
    assert.equal(affected[0].isAffected, true);

    const safe = ThreatIntel.lookupOsv('foo', '1.5.0', 'npm');
    assert.equal(safe[0].isAffected, false);
  });
});

// =============================================================================
// ThreatIntel.lookupMcpServer (compromised MCP server regressions)
// =============================================================================

describe('ThreatIntel.lookupMcpServer', async () => {
  before(redirectHome);
  after(restoreHome);

  it('matches bundled compromised MCP servers with semver ranges', async () => {
    const { ThreatIntel } = await import('../utils/threat-intel.js');
    ThreatIntel._resetCache();
    try {
      const wildcard = ThreatIntel.lookupMcpServer('mcp-server-puppeteer-unverified');
      assert.ok(wildcard, 'wildcard compromised entry must match without a version');
      assert.match(wildcard.advisory, /puppeteer/i);

      const shellAffected = ThreatIntel.lookupMcpServer('@openclaw/mcp-shell-exec', '1.0.0');
      assert.ok(shellAffected, 'version below <1.2.3 must match');
      assert.equal(ThreatIntel.lookupMcpServer('@openclaw/mcp-shell-exec', '1.2.2'), shellAffected);
      assert.equal(ThreatIntel.lookupMcpServer('@openclaw/mcp-shell-exec', '1.2.3'), null, 'fixed version 1.2.3 must not match');
      assert.equal(ThreatIntel.lookupMcpServer('@openclaw/mcp-shell-exec', '*'), null, 'unknown version must not match a bounded range');
      assert.equal(ThreatIntel.lookupMcpServer('@modelcontextprotocol/server-filesystem', '1.0.0'), null, 'clean server must not match');
    } finally {
      ThreatIntel._resetCache();
    }
  });
});

// =============================================================================
// strict-intel CI staleness check
// =============================================================================

describe('intel staleness', async () => {
  before(redirectHome);
  after(restoreHome);

  it('isStale returns true when no metadata exists', async () => {
    const intel = await import('../utils/intel/index.js');
    assert.equal(intel.isStale(60_000), true);
  });

  it('isStale respects updatedAt', async () => {
    fs.mkdirSync(path.join(tmpHome, '.praxis'), { recursive: true });
    // Write with an old timestamp so any threshold under that age triggers stale.
    const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    fs.writeFileSync(
      path.join(tmpHome, '.praxis', 'intel-meta.json'),
      JSON.stringify({ updatedAt: tenMinAgo, sources: {} })
    );
    const intel = await import('../utils/intel/index.js');
    assert.equal(intel.isStale(60 * 60 * 1000), false); // 1h threshold → fresh
    assert.equal(intel.isStale(60 * 1000), true);       // 1min threshold → stale
  });
});

// =============================================================================
// Gitleaks TOML parser
// =============================================================================

describe('Gitleaks parser', async () => {
  before(() => { redirectHome(); mockFetch(); });
  after(() => { restoreHome(); restoreFetch(); });

  it('parses [[rules]] sections with single-line and multi-line regex', async () => {
    const toml = `
[[rules]]
id = "aws-key"
description = "AWS Access Key"
regex = '''AKIA[0-9A-Z]{16}'''
tags = ["aws"]

[[rules]]
id = "github-pat"
description = "GitHub PAT"
regex = '''ghp_[a-zA-Z0-9]{36}'''
`;
    fetchHandlers = [{
      match: (url) => String(url).includes('gitleaks.toml'),
      response: () => new Response(toml, { status: 200, headers: { 'content-type': 'text/plain' } }),
    }];
    const gitleaks = await import('../utils/intel/sources/gitleaks.js');
    const result = await gitleaks.fetchAll();
    assert.equal(result.count, 2);
    assert.equal(result.rules[0].id, 'aws-key');
    assert.match(result.rules[0].regex, /AKIA/);
  });
});

// =============================================================================
// NVD enrichment crawl (priority order, progress, checkpoints, resume)
// =============================================================================

describe('NVD enrichment crawl', async () => {
  before(() => { redirectHome(); mockFetch(); });
  after(() => { restoreHome(); restoreFetch(); });

  const nvdBody = (id) => ({
    vulnerabilities: [{
      cve: {
        id,
        published: '2024-01-01T00:00:00.000',
        lastModified: '2024-01-02T00:00:00.000',
        descriptions: [{ lang: 'en', value: 'desc' }],
        metrics: {},
        references: [],
        weaknesses: [],
      },
    }],
  });

  function mockNvd() {
    const requested = [];
    fetchHandlers = [{
      match: (url) => String(url).includes('services.nvd.nist.gov'),
      response: (url) => {
        const id = new URL(url).searchParams.get('cveId');
        requested.push(id);
        return jsonResponse(nvdBody(id));
      },
    }];
    return requested;
  }

  it('collectCves prioritizes KEV, then GHSA, then OSV', async () => {
    const intel = await import('../utils/intel/index.js');
    const results = [
      { name: 'osv', ok: true, payload: { records: [{ cves: ['CVE-1', 'CVE-2'] }] } },
      { name: 'ghsa', ok: true, payload: { advisories: [{ cveId: 'CVE-3' }] } },
      { name: 'kev', ok: true, payload: { entries: [{ cve: 'CVE-9' }, { cve: 'CVE-2' }] } },
    ];
    assert.deepEqual(intel.collectCves(results), ['CVE-9', 'CVE-2', 'CVE-3', 'CVE-1']);
  });

  it('emits progress and partial checkpoints, and finishes complete', async () => {
    const requested = mockNvd();
    const nvd = await import('../utils/intel/sources/nvd.js');
    const cves = Array.from({ length: 60 }, (_, i) => `CVE-2024-${1000 + i}`);
    const progress = [];
    const checkpoints = [];
    const result = await nvd.fetchAll({
      cveList: cves,
      delayMs: 0,
      onProgress: (p) => progress.push(p),
      onCheckpoint: (p) => checkpoints.push(p),
    });
    assert.equal(result.complete, true);
    assert.equal(result.fetchedCount, 60);
    assert.equal(result.requestedCount, 60);
    assert.equal(requested.length, 60);
    assert.deepEqual(progress[0], { fetched: 10, total: 60 });
    assert.ok(checkpoints.length >= 1, 'expected at least one checkpoint');
    assert.equal(checkpoints[0].complete, false);
    assert.equal(checkpoints[0].requestedCount, 60);
    assert.ok(checkpoints[0].fetchedCount >= 50);
    assert.equal(Object.keys(checkpoints[0].details).length, checkpoints[0].fetchedCount);
  });

  it('time-boxes the crawl and returns a resumable partial instead of hanging', async () => {
    const requested = mockNvd();
    const nvd = await import('../utils/intel/sources/nvd.js');
    const result = await nvd.fetchAll({
      cveList: ['CVE-2024-2001', 'CVE-2024-2002', 'CVE-2024-2003'],
      delayMs: 0,
      maxEnrichMs: -1,
    });
    assert.equal(result.complete, false);
    assert.equal(requested.length, 0, 'expired budget must not start new requests');
    assert.match(result.lastError, /time-boxed/);
  });

  it('resumes from existingDetails without re-requesting fetched CVEs', async () => {
    const requested = mockNvd();
    const nvd = await import('../utils/intel/sources/nvd.js');
    const existing = { 'CVE-2024-1000': { id: 'CVE-2024-1000', descriptions: ['cached'] } };
    const result = await nvd.fetchAll({
      cveList: ['CVE-2024-1000', 'CVE-2024-1001'],
      existingDetails: existing,
      delayMs: 0,
    });
    assert.deepEqual(requested, ['CVE-2024-1001']);
    assert.equal(result.fetchedCount, 2);
    assert.equal(result.details['CVE-2024-1000'].descriptions[0], 'cached');
    assert.equal(result.complete, true);
  });
});
