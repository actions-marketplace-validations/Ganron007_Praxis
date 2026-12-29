/**
 * JSON output formatter.
 *
 * Reports are emitted with `schemaVersion` so consumers can pin to a
 * version. Bump the version when the shape changes in a breaking way.
 *
 * Scanner hardening: secret-category findings never expose their raw
 * matched value — `matched` is redacted centrally so no consumer of the
 * JSON report can leak a credential. Finding paths are normalised against the scan
 * root by the orchestrator, so no consumer can receive an absolute path either.
 */

import { redactFinding } from './redact.js';

const SCHEMA_VERSION = 3;

export default function json(report, options = {}) {
  const { pretty = true } = options;
  const enriched = {
    schemaVersion: SCHEMA_VERSION,
    ...report,
  };
  if (Array.isArray(enriched.findings)) {
    enriched.findings = enriched.findings.map(redactFinding);
  }
  if (enriched.categories && typeof enriched.categories === 'object') {
    enriched.categories = Object.fromEntries(
      Object.entries(enriched.categories).map(([cat, entry]) => {
        if (entry && typeof entry === 'object' && Array.isArray(entry.findings)) {
          return [cat, { ...entry, findings: entry.findings.map(redactFinding) }];
        }
        return [cat, entry];
      })
    );
  }
  return pretty
    ? JSON.stringify(enriched, null, 2)
    : JSON.stringify(enriched);
}

export { redactFinding, SCHEMA_VERSION };
