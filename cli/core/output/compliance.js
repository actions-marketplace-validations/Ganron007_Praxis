import { getStandardsSummary } from '../../utils/standards/index.js';

export default function renderComplianceReport(report, _options = {}) {
  const findings = report.findings || [];

  // `scan standard --format compliance` already carries a selected standard
  // and its 3-state control model. Render that exact standard instead of
  // silently falling back to the legacy OWASP-LLM/NIST summary.
  if (report.standard) {
    const standard = report.standard;
    const controls = report.controls || [];
    const flagged = controls.filter(c => c.status === 'flagged' || c.findingCount > 0);
    const clear = controls.filter(c => c.status === 'clear');
    const notAssessable = controls.filter(c => c.status === 'not_statically_assessable');
    const lines = [
      '================================================================================',
      '                      PRAXIS STANDARD CONTROL REPORT',
      '================================================================================',
      `Standard:       ${standard.title} (v${standard.version})`,
      `URL:            ${standard.url}`,
      `Scanned At:     ${report.scannedAt || new Date().toISOString()}`,
      `Total Findings: ${findings.length}`,
      `Security Score: ${report.score ?? 100}/100 (Grade: ${report.grade || 'A'})`,
      '',
      'Control references only — this report is not a compliance certification.',
      'Legend: FLAGGED = finding mapped; NO FINDINGS MAPPED = no static finding;',
      '         NOT STATICALLY ASSESSABLE = no deterministic static producer.',
      '',
      '--------------------------------------------------------------------------------',
      ' 3-STATE CONTROL SUMMARY',
      '--------------------------------------------------------------------------------',
      `  FLAGGED:                    ${flagged.length} of ${controls.length}`,
      `  NO FINDINGS MAPPED:         ${clear.length} of ${controls.length}`,
      `  NOT STATICALLY ASSESSABLE:  ${notAssessable.length} of ${controls.length}`,
      '',
      '--------------------------------------------------------------------------------',
      ' CONTROL MAPPINGS',
      '--------------------------------------------------------------------------------',
    ];
    for (const ctrl of controls) {
      const status = ctrl.status === 'flagged' || ctrl.findingCount > 0
        ? 'FLAGGED'
        : ctrl.status === 'not_statically_assessable' ? 'NOT STATICALLY ASSESSABLE' : 'NO FINDINGS MAPPED';
      lines.push(`  [${status}] ${ctrl.id}: ${ctrl.title}`);
      if (ctrl.description) lines.push(`    ${ctrl.description}`);
      if (status === 'FLAGGED') {
        lines.push(`    Flagged Occurrences: ${ctrl.findingCount || 0}`);
        for (const f of findings) {
          const ids = (f.standards || {})[standard.name] || [];
          if (!ids.includes(ctrl.id)) continue;
          lines.push(`      - [${String(f.severity || 'medium').toUpperCase()}] ${f.file}${f.line ? ` (line ${f.line})` : ''}`);
          lines.push(`        Finding: ${f.title || f.rule || 'untitled'}`);
          lines.push(`        Remediation: ${f.fix || f.remediation || 'Refer to Praxis guidelines'}`);
        }
      }
      lines.push('');
    }
    lines.push('================================================================================');
    return lines.join('\n');
  }

  const summary = getStandardsSummary(findings);

  // Scope: OWASP LLM Top 10 and NIST AI 600-1 only (the other six shipped
  // standards are covered by the Web UI Standards matrix / scan standard).
  const owasp = summary['owasp-llm'];
  const nist = summary['nist-ai-600-1'];

  const lines = [];
  lines.push('================================================================================');
  lines.push('                      PRAXIS CONTROL SUMMARY REPORT');
  lines.push('================================================================================');
  lines.push(`Scanned At:     ${report.scannedAt || new Date().toISOString()}`);
  lines.push(`Total Findings: ${findings.length}`);
  lines.push(`Security Score: ${report.score ?? 100}/100 (Grade: ${report.grade || 'A'})`);
  lines.push('');
  lines.push('Control references only — this report is not a compliance certification.');
  lines.push('');

  lines.push('--------------------------------------------------------------------------------');
  lines.push(' STANDARDS COVERAGE SUMMARY');
  lines.push('--------------------------------------------------------------------------------');
  if (owasp) {
    lines.push(`  * ${owasp.title} (v${owasp.version}):`);
    lines.push(`    - Controls Flagged: ${owasp.flaggedControls} of ${owasp.totalControls} (${owasp.coverage})`);
  }
  if (nist) {
    lines.push(`  * ${nist.title} (v${nist.version}):`);
    lines.push(`    - Controls Flagged: ${nist.flaggedControls} of ${nist.totalControls} (${nist.coverage})`);
  }
  lines.push('');

  lines.push('--------------------------------------------------------------------------------');
  lines.push(' DETAILED CONTROL MAPPINGS');
  lines.push('--------------------------------------------------------------------------------');

  const renderDetailedStandard = (std) => {
    if (!std) return;
    lines.push(`### Standard: ${std.title} (v${std.version})`);
    lines.push(`URL: ${std.url}`);
    lines.push('');
    const flagged = (std.controls || []).filter(c => c.findingCount > 0);
    if (flagged.length === 0) {
      lines.push('  ○ No findings mapped in statically assessable controls (not a compliance certification).');
      lines.push('');
      return;
    }

    for (const ctrl of flagged) {
      lines.push(`  [FLAGGED] Control ${ctrl.id}: ${ctrl.title}`);
      if (ctrl.description) {
        lines.push(`    Description: ${ctrl.description}`);
      }
      lines.push(`    Flagged Occurrences: ${ctrl.findingCount}`);
      lines.push('');
      
      // List matching findings
      const matchingFindings = findings.filter(f => {
        const stdMap = f.standards || {};
        const ctrlIds = stdMap[std.name] || [];
        return ctrlIds.includes(ctrl.id);
      });

      for (const f of matchingFindings) {
        lines.push(`      - [${f.severity.toUpperCase()}] ${f.file}${f.line ? ` (line ${f.line})` : ''}`);
        lines.push(`        Finding: ${f.title}`);
        lines.push(`        Remediation: ${f.fix || f.remediation || 'Refer to Praxis guidelines'}`);
      }
      lines.push('');
    }
  };

  if (owasp) renderDetailedStandard(owasp);
  if (nist) renderDetailedStandard(nist);

  lines.push('================================================================================');
  lines.push('                              GRC RECOMMENDATIONS');
  lines.push('================================================================================');
  if (findings.length === 0) {
    lines.push('  1. Maintain current posture by scheduling regular automated scans.');
    lines.push('  2. Enable real-time commit hooks to prevent future secret exposure.');
  } else {
    lines.push('  1. Prioritize critical and high severity findings matching OWASP LLM01/LLM02.');
    lines.push('  2. Implement runtime guardrails to satisfy NIST AI 600-1 inputs/outputs mapping.');
    lines.push('  3. Remediate flagged findings before promoting code to production environments.');
  }
  lines.push('================================================================================');

  return lines.join('\n');
}
