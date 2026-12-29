/**
 * Client store (UI-01): single mutable state object threaded through
 * views. Bootstrap data (agents/standards/version) is server-injected
 * non-sensitive JSON; everything else loads through the API.
 */

export function loadBootstrap() {
  const el = document.getElementById('praxis-bootstrap');
  if (!el) return { version: '', agents: [], standards: [] };
  try { return JSON.parse(el.textContent || '{}'); } catch { return { version: '', agents: [], standards: [] }; }
}

export const state = {
  bootstrap: { version: '', agents: [], standards: [] },
  config: null,
  projects: [],
  jobs: [],
  portfolio: null,
  selectedReport: null, // { projectId, jobId, ...report }
  selectedFindingIdx: -1,
  route: 'overview',
  filters: { severity: 'all', category: 'all', source: 'all', tier: 'all', search: '', control: '' },
  standards: { selected: 'owasp-llm', status: 'all', source: 'all', search: '' },
  inventoryTab: 'abom',
};

export function tierCountsOf(report) {
  if (report?.tierCounts && typeof report.tierCounts === 'object') return report.tierCounts;
  const counts = { proven: 0, heuristic: 0, advisory: 0 };
  for (const f of report?.findings || []) {
    const t = ['proven', 'heuristic', 'advisory'].includes(f.evidenceTier) ? f.evidenceTier : 'heuristic';
    counts[t]++;
  }
  return counts;
}
