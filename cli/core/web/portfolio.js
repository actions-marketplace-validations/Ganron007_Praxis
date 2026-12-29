/**
 * Multi-repo portfolio aggregation (FEAT-05).
 *
 * Pure aggregation over the project registry: per-project latest-report
 * metrics (score, findings by severity/source/category), fleet totals, and
 * a project × category heatmap matrix for the Portfolio view. Report
 * loading is injected (`loadLatest(project) -> {report, savedAt} | null`)
 * so the server can source reports from memory jobs or disk while tests
 * stub freely. Missing reports surface as `no-baseline` (never fabricated);
 * reports older than `staleMs` are flagged `stale` and excluded from
 * nothing — they still count, but the UI badges them honestly.
 */

export const PORTFOLIO_STALE_MS = 7 * 24 * 60 * 60 * 1000;

function countBy(findings, keyOf) {
  // Map-backed: hand-written disk reports could carry adversarial keys
  // ('__proto__') that a plain object would mishandle.
  const counts = new Map();
  for (const f of findings) {
    const k = String(keyOf(f) || 'unknown');
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  return Object.fromEntries(counts);
}

export function buildPortfolio(projects, loadLatest, { now = Date.now(), staleMs = PORTFOLIO_STALE_MS, maxCols = 8 } = {}) {
  const rows = [];
  const categoryTotals = new Map();

  for (const project of projects || []) {
    let latest;
    try { latest = loadLatest(project); } catch { latest = null; }
    if (!latest?.report) {
      rows.push({
        id: project.id,
        name: project.name || project.id,
        kind: project.kind || 'local',
        present: project.present !== false,
        status: 'no-baseline',
        stale: false,
        score: null,
        findings: 0,
        bySeverity: {},
        bySource: {},
        byCategory: {},
        lastScanAt: null,
        jobId: null,
      });
      continue;
    }
    const findings = Array.isArray(latest.report.findings) ? latest.report.findings : [];
    const byCategory = countBy(findings, f => f.category);
    for (const [cat, n] of Object.entries(byCategory)) {
      categoryTotals.set(cat, (categoryTotals.get(cat) || 0) + n);
    }
    const savedMs = latest.savedAt ? Date.parse(latest.savedAt) : NaN;
    const stale = !Number.isFinite(savedMs) || (now - savedMs) > staleMs;
    rows.push({
      id: project.id,
      name: project.name || project.id,
      kind: project.kind || 'local',
      present: project.present !== false,
      status: stale ? 'stale' : 'ok',
      stale,
      score: Number.isFinite(latest.report.score) ? latest.report.score : null,
      findings: findings.length,
      bySeverity: countBy(findings, f => String(f.severity || 'unknown').toLowerCase()),
      bySource: countBy(findings, f => f.source || 'unknown'),
      byCategory,
      lastScanAt: latest.savedAt || null,
      jobId: latest.jobId || null,
    });
  }

  const categories = [...categoryTotals.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, maxCols)
    .map(([cat]) => cat);

  const cells = {};
  let max = 0;
  for (const row of rows) {
    cells[row.id] = {};
    for (const cat of categories) {
      const n = Object.hasOwn(row.byCategory, cat) ? row.byCategory[cat] : 0;
      cells[row.id][cat] = n;
      if (n > max) max = n;
    }
  }

  const scored = rows.filter(r => r.score !== null);
  const totals = {
    projects: rows.length,
    scanned: rows.filter(r => r.status !== 'no-baseline').length,
    stale: rows.filter(r => r.status === 'stale').length,
    findings: rows.reduce((n, r) => n + r.findings, 0),
    critical: rows.reduce((n, r) => n + (r.bySeverity.critical || 0), 0),
    high: rows.reduce((n, r) => n + (r.bySeverity.high || 0), 0),
    avgScore: scored.length ? Math.round((scored.reduce((n, r) => n + r.score, 0) / scored.length) * 10) / 10 : null,
  };

  return {
    generatedAt: new Date(now).toISOString(),
    projects: rows,
    heatmap: { categories, rows: rows.map(r => r.id), cells, max },
    totals,
  };
}
