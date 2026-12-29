/**
 * NIST AI 600-1 — Generative AI Profile (companion to AI RMF 1.0).
 * https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
 *
 * The profile lists actions tagged with prefixes for each RMF function
 * (GV/MP/MS/MG) tailored to GenAI. We use a representative subset.
 */

export const name = 'nist-ai-600-1';
export const version = '1.0';
export const title = 'NIST AI 600-1 (Generative AI Profile)';
export const description = 'GenAI-specific risk management actions complementing NIST AI RMF 1.0.';
export const url = 'https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf';

export const controls = [
  { id: 'GV-1.3-GAI', title: 'Govern: GenAI policies & procedures',     description: 'Establish policies addressing GenAI-specific risks.' },
  { id: 'GV-4.1-GAI', title: 'Govern: organizational responsibility',   description: 'Define roles for GenAI risk decisions and tool use.' },
  { id: 'MP-2.3-GAI', title: 'Map: dangerous/violent content risks',    description: 'Identify CBRN, malicious code, and harmful-output risks.' },
  { id: 'MP-5.1-GAI', title: 'Map: information integrity',              description: 'Identify confabulation, prompt injection, data integrity risks.' },
  { id: 'MS-2.6-GAI', title: 'Measure: harmful content / safety',       description: 'Assess outputs for harmful, biased, or unsafe content.' },
  { id: 'MS-2.7-GAI', title: 'Measure: security and adversarial robustness', description: 'Evaluate robustness against adversarial inputs and exfiltration.' },
  { id: 'MS-2.10-GAI', title: 'Measure: information security',          description: 'Test for leakage of training data, secrets, system prompts.' },
  { id: 'MG-2.2-GAI', title: 'Manage: data privacy & confidentiality',  description: 'Mitigate disclosure of PII and confidential data.' },
  { id: 'MG-3.2-GAI', title: 'Manage: third-party / supply chain',      description: 'Manage risks from third-party models, datasets, components.' },
  { id: 'MG-4.1-GAI', title: 'Manage: ongoing monitoring',              description: 'Continuous monitoring for new GenAI risks post-deployment.' },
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

  if (cat === 'agentic' || cat === 'agent-config' || /agent.?config|\.cursorrules|claude\.md|\.windsurfrules/.test(text)) { ids.add('GV-1.3-GAI'); ids.add('GV-4.1-GAI'); }
  if (/prompt.?inject|jailbreak/.test(text) || owasp === 'ASI01') { ids.add('MP-5.1-GAI'); ids.add('MS-2.7-GAI'); }
  if (owasp === 'ASI06' || /poison|tamper|memory|rag\b|embedding/.test(text)) ids.add('MP-5.1-GAI');
  if (cat === 'llm' && /toxic|harm|unsafe/.test(text)) { ids.add('MP-2.3-GAI'); ids.add('MS-2.6-GAI'); }
  if (aiCtx && (cat === 'secrets' || cat === 'history' || cat === 'git-history' || cwe === 'CWE-200' || cwe === 'CWE-312' || cwe === 'CWE-798')) { ids.add('MG-2.2-GAI'); ids.add('MS-2.10-GAI'); }
  if ((cat === 'supply-chain' && aiCtx) || (cat === 'deps' && aiCtx) || owasp === 'ASI04') ids.add('MG-3.2-GAI');
  if (/mcp|tool.?poison/.test(text) || owasp === 'ASI05' || owasp === 'ASI08' || owasp === 'ASI09' || owasp === 'ASI10') ids.add('MG-4.1-GAI');

  return [...ids];
}
