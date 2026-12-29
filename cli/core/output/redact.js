/**
 * Centralized Secret Redaction Helpers
 * =====================================
 *
 * Single source of truth for deciding whether a finding carries sensitive
 * credential material and redacting matched values, code-context snippets,
 * and terminal diff lines.
 */

import path from 'path';
import { SECRET_PATTERNS } from '../../utils/patterns.js';

const SECRET_RULE_RE = /secret|api[\s_-]?key|access[\s_-]?key|token|password|credential|private[\s_-]?key|service[\s_-]?account|(?:aws|gcp|google|github|gitlab|openai|anthropic|crypto)[\s_-]?(?:access|secret|session|api)?[\s_-]?key|hardcoded[\s_-]?key/i;

/**
 * Determine whether a finding represents a credential / secret match.
 */
export function isSecretFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  if (finding.category === 'secrets' || finding.category === 'secret') return true;
  return SECRET_RULE_RE.test(String(finding.rule || finding.patternName || ''));
}

/**
 * Mask a raw secret value, keeping only a short non-sensitive prefix.
 */
export function redactSecret(value, prefixLen = 3) {
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (!str) return '';
  return `${str.slice(0, prefixLen)}***`;
}

/**
 * Return a copy of `finding` with raw secret matches and `codeContext` lines
 * redacted and file separators normalized.
 */
export function redactFinding(finding) {
  if (!finding || typeof finding !== 'object') return finding;
  const secret = isSecretFinding(finding);
  const out = { ...finding };
  const rawMatch = finding.matched ? String(finding.matched) : '';

  if (finding.matched) {
    out.matched = secret ? redactSecret(rawMatch) : rawMatch.slice(0, 160);
  }
  if (secret && Array.isArray(out.codeContext)) {
    out.codeContext = out.codeContext.map(entry => ({
      ...entry,
      text: (entry.highlight || (rawMatch && String(entry.text || '').includes(rawMatch)))
        ? '[REDACTED]'
        : entry.text,
    }));
  }
  if (secret) {
    if (out.aiReason !== undefined) out.aiReason = maskLineSecrets(String(out.aiReason), rawMatch);
    if (out.aiFix !== undefined) out.aiFix = maskLineSecrets(String(out.aiFix), rawMatch);
  }
  if (out.file) {
    out.file = String(out.file).split(path.sep).join('/').replace(/\\/g, '/');
  }
  return out;
}

/**
 * Mask sensitive quoted values or a known raw secret inside a source line
 * for safe terminal diff display.
 */
export function maskLineSecrets(line, rawSecret) {
  let masked = String(line ?? '');
  // PEM private-key blocks (header line; body follows on later lines).
  masked = masked.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----.*$/gm, '[REDACTED]');
  // AI verdicts may echo a secret after the scanner has already stripped the
  // finding's raw `matched` value. Re-apply the canonical secret patterns so
  // bare tokens in prose cannot survive solely because rawMatch is absent.
  for (const pattern of SECRET_PATTERNS) {
    const flags = pattern.regex.flags.includes('g') ? pattern.regex.flags : `${pattern.regex.flags}g`;
    const re = new RegExp(pattern.regex.source, flags);
    masked = masked.replace(re, match => {
      const text = String(match);
      return `${text.slice(0, 4)}${'*'.repeat(Math.min(Math.max(text.length - 4, 4), 12))}`;
    });
  }
  if (rawSecret && typeof rawSecret === 'string' && rawSecret.length >= 4) {
    const prefix = rawSecret.slice(0, Math.min(4, rawSecret.length));
    const replacement = `${prefix}${'*'.repeat(Math.min(Math.max(rawSecret.length - 4, 4), 12))}`;
    masked = masked.split(rawSecret).join(replacement);
  }
  // Quoted values first — symbols and spaces included, consuming both
  // quotes so no doubled trailing quote remains. Upstream pipelines strip
  // `matched` before evidence rendering, so this must work with no
  // rawSecret; symbol-bearing passwords previously survived because the
  // quoted-token class excluded `!` (user-sim catch).
  masked = masked.replace(/(["'])([^"'\n]{8,})\1/g, (_, _q, val) => {
    return `"${val.slice(0, 4)}${'*'.repeat(Math.min(Math.max(val.length - 4, 4), 12))}"`;
  });
  // Bare assignment RHS values (unquoted). No quotes are added, so the
  // quoted pass above cannot leave a doubled trailing quote behind.
  masked = masked.replace(/(password|passwd|db_password|admin_password|root_password|api[\s_-]?key|secret|token)\s*[:=]\s*([^\s"']{8,})/gi, (_, key, val) => {
    return `${key}=${val.slice(0, 4)}${'*'.repeat(Math.min(Math.max(val.length - 4, 4), 12))}`;
  });
  return masked;
}
