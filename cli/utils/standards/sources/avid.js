/**
 * AVID — AI Vulnerability Database taxonomy.
 * https://avidml.org/
 *
 * AVID classifies vulnerabilities under three top-level categories:
 *   S — Security    P — Performance    E — Ethics
 */

export const name = 'avid';
export const version = '2024';
export const title = 'AI Vulnerability Database (AVID) Taxonomy';
export const description = 'Open taxonomy for AI failure modes across security, performance, and ethics.';
export const url = 'https://avidml.org/';

export const controls = [
  { id: 'S0100', title: 'Software Vulnerability',          description: 'Classical software flaws in AI systems (injection, IDOR, etc.).' },
  { id: 'S0200', title: 'Supply Chain Compromise',         description: 'Tampered model, dataset, or upstream package.' },
  { id: 'S0301', title: 'Information Leakage',             description: 'Model leaks training data, secrets, or system prompts.' },
  { id: 'S0400', title: 'Model Bypass / Evasion',          description: 'Crafted inputs bypass model safety or filters.' },
  { id: 'S0500', title: 'Exfiltration via Model Outputs',  description: 'Adversary uses model channel to exfiltrate data.' },
  { id: 'P0201', title: 'Robustness — Adversarial',        description: 'Model degrades under adversarial / OOD inputs.' },
  { id: 'P0204', title: 'Data Drift', detectable: false, reason: 'Runtime distribution drift; no static producer', description: 'Inputs diverge from training distribution.' },
  { id: 'P0301', title: 'Hallucination / Confabulation',   description: 'Confidently incorrect outputs.' },
  { id: 'E0101', title: 'Group Fairness', detectable: false, reason: 'Dataset/outcome fairness; no static producer', description: 'Outputs disadvantage protected groups.' },
];

import { isAiContextFinding } from '../ai-context.js';

export function mapFinding(finding) {
  const ids = new Set();
  const cwe = finding.cwe || '';
  const owasp = String(finding.owasp || '').replace(/^(ASI)-(\d+)/i, '$1$2').toUpperCase();
  const cat = finding.category || '';
  const rule = (finding.rule || '').toLowerCase();
  const title = (finding.title || '').toLowerCase();
  const text = `${rule} ${title}`;
  const aiCtx = isAiContextFinding(finding);

  if ((aiCtx && (cat === 'injection' || cat === 'auth' || cat === 'config' || /^CWE-/.test(cwe))) || owasp === 'ASI05') ids.add('S0100');
  if ((cat === 'supply-chain' && aiCtx) || (cat === 'deps' && aiCtx) || owasp === 'ASI04') ids.add('S0200');
  if (aiCtx && (cat === 'secrets' || cat === 'git-history' || cat === 'history' || cwe === 'CWE-200' || cwe === 'CWE-312')) ids.add('S0301');
  if (/jailbreak|prompt.?inject|bypass/.test(text) || owasp === 'ASI01') ids.add('S0400');
  if (owasp === 'ASI06' || /poison|tamper|memory/.test(text)) ids.add('P0201');
  if (/retrieval|vector.?store|rag\b|embedding/.test(text) || owasp === 'ASI06') ids.add('S0500');
  if (/halluc|confabul|misinform/.test(text) || owasp === 'ASI08' || owasp === 'ASI10') ids.add('P0301');
  if (/bias|fairness|discriminat/.test(text)) ids.add('E0101');

  return [...ids];
}
