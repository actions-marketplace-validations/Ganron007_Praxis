/**
 * Inventory (UI-01): ABOM & attack surface + 28-agent roster with honest
 * per-agent status (Completed / Failed / Timed Out / Skipped — never a
 * false CLEAN on failed agents).
 */
import { esc, onAction } from '../dom.js';
import { state } from '../state.js';

function agentStatus(report, agent) {
  const skipped = (report?.skippedAgents || []).find(a => a.agent === agent.name);
  if (skipped) return { label: 'SKIPPED', cls: 'badge-skip', detail: skipped.reason || '' };
  // Stored web payloads key telemetry as `agents` (older reports) or
  // `agentResults` (current) — accept both so roster status is honest.
  const result = (report?.agentResults || report?.agents || []).find(a => a.agent === agent.name);
  if (!result) return { label: '—', cls: 'badge-nofindings', detail: 'no result in this report' };
  if (!result.success) {
    const timedOut = /timed out|timeout/i.test(result.error || '');
    return { label: timedOut ? 'TIMED OUT' : 'FAILED', cls: 'badge-fail', detail: result.error || '' };
  }
  return { label: 'COMPLETED', cls: 'badge-ok', detail: '' };
}

export function mountInventory(root) {
  const report = state.selectedReport;
  const tab = state.inventoryTab || 'abom';
  let body;
  if (tab === 'roster') {
    const counts = new Map();
    for (const f of report?.findings || []) counts.set(f.source || 'Unknown', (counts.get(f.source || 'Unknown') || 0) + 1);
    body = `
      <div class="card card-flush"><table class="tbl roster-tbl">
        <thead><tr><th class="col-agent">Agent</th><th class="col-category">Category</th><th class="col-status">Status</th><th class="num col-findings">Findings</th></tr></thead>
        <tbody>
        ${(state.bootstrap.agents || []).map(a => {
          const st = agentStatus(report, a);
          return `<tr>
            <td class="roster-agent"><span class="strong">${esc(a.name)}</span><div class="small muted">${esc(a.desc || '')}</div></td>
            <td class="roster-cat"><span class="pill">${esc(a.category || '')}</span></td>
            <td class="roster-status"><span class="pill ${st.cls}" ${st.detail ? `title="${esc(st.detail)}"` : ''}>${st.label}</span></td>
            <td class="num roster-count">${counts.get(a.name) || 0}</td>
          </tr>`;
        }).join('')}
        </tbody></table></div>
      ${report ? '' : '<p class="small muted mt-3">Run a scan to populate per-agent status — roster metadata above is static.</p>'}`;
  } else {
    const recon = report?.recon || {};
    const rows = [];
    const push = (k, v) => { if (v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length)) rows.push([k, Array.isArray(v) ? v.join(', ') : String(v)]); };
    push('Frameworks', recon.frameworks);
    push('Languages', recon.languages ? [...recon.languages] : null);
    push('Model files present', recon.hasModelFiles ? 'yes' : recon.hasModelFiles === false ? 'no' : null);
    push('MCP servers', recon.mcpServers);
    push('AI endpoints', recon.aiEndpoints);
    push('Files discovered', recon.files?.length ?? recon.fileCount);
    body = rows.length ? `
      <div class="card card-flush"><table class="tbl kv-tbl"><tbody>
      ${rows.map(([k, v]) => `<tr><td class="muted kv-key">${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}
      </tbody></table></div>` : `
      <div class="empty"><h3>No inventory data</h3><p>ABOM rows are generated only from detected recon evidence — nothing is fabricated. Run a scan to populate this view.</p></div>`;
  }
  root.innerHTML = `
    <div class="view-head"><h1 class="view-title">Inventory</h1><span class="view-sub">ABOM, attack surface & agent roster</span></div>
    <div class="subtabs">
      <button type="button" class="chip ${tab === 'abom' ? 'active' : ''}" data-action="inv-tab" data-tab="abom">ABOM &amp; Attack Surface</button>
      <button type="button" class="chip ${tab === 'roster' ? 'active' : ''}" data-action="inv-tab" data-tab="roster">Agent Roster (${(state.bootstrap.agents || []).length})</button>
    </div>
    ${body}`;
}

onAction('inv-tab', (ds) => { state.inventoryTab = ds.tab; document.dispatchEvent(new CustomEvent('praxis:rerender')); });
