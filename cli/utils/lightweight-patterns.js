/**
 * Lightweight code patterns for non-orchestrator flows (DES-06).
 * ==============================================================
 *
 * `praxis score`, `praxis watch` (quick mode), and `praxis scan secrets`
 * run a single regex pass via `scanFileSecrets` instead of the 28-agent
 * orchestrator. They used to consume a duplicated `SECURITY_PATTERNS`
 * table in patterns.js whose checks are all owned by agent rule tables
 * with equal or better precision. This module is the single composition
 * point: agent tables stay the canonical owners, and lightweight flows
 * borrow them (tagged `category: 'vulnerability'` to preserve the
 * secrets-vs-vulnerabilities split those flows report on).
 */

import { PATTERNS as INJECTION_PATTERNS } from '../agents/injection-tester.js';
import { PATTERNS as AUTH_PATTERNS } from '../agents/auth-bypass-agent.js';
import { CONFIG_PATTERNS } from '../agents/config-auditor.js';

let cached = null;

/**
 * Agent-owned code patterns tagged for the lightweight scanner pass.
 * Returns shallow copies so shared agent tables are never mutated.
 */
export function getLightweightCodePatterns() {
  if (!cached) {
    cached = [...INJECTION_PATTERNS, ...AUTH_PATTERNS, ...CONFIG_PATTERNS]
      .map(p => ({ ...p, category: 'vulnerability' }));
  }
  return cached;
}
