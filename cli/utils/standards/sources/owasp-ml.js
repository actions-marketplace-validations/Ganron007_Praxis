/**
 * OWASP Machine Learning Security Top 10.
 * https://owasp.org/www-project-machine-learning-security-top-10/
 *
 * Covers classical ML model attacks (separate from the LLM Top 10).
 */

export const name = 'owasp-ml';
export const version = '2023';
export const title = 'OWASP Machine Learning Security Top 10';
export const description = 'Top risks specific to machine learning systems.';
export const url = 'https://owasp.org/www-project-machine-learning-security-top-10/';

export const controls = [
  { id: 'ML01', title: 'Input Manipulation Attack',  description: 'Adversarial inputs cause incorrect predictions.' },
  { id: 'ML02', title: 'Data Poisoning Attack',      description: 'Tainted training data biases or backdoors model.' },
  // METH-01: runtime/training-time attacks with no deterministic static
  // producer in the 28 built-in agents — reported as
  // not_statically_assessable, never as assessed-clean.
  { id: 'ML03', title: 'Model Inversion Attack',     detectable: false, reason: 'Runtime query-time attack; no static producer', description: 'Reconstruct training data from model outputs.' },
  { id: 'ML04', title: 'Membership Inference Attack', detectable: false, reason: 'Runtime query-time attack; no static producer', description: 'Determine if a record was in the training set.' },
  { id: 'ML05', title: 'Model Theft',                description: 'Steal model weights via API or filesystem access.' },
  { id: 'ML06', title: 'AI Supply Chain Attacks',    description: 'Compromised pretrained models or libraries.' },
  { id: 'ML07', title: 'Transfer Learning Attack',   detectable: false, reason: 'Training-time attack; no static producer', description: 'Backdoors propagated from upstream pretrained model.' },
  { id: 'ML08', title: 'Model Skewing',              detectable: false, reason: 'Runtime feedback-loop attack; no static producer', description: 'Feedback loops bias online models.' },
  { id: 'ML09', title: 'Output Integrity Attack',    detectable: false, reason: 'Runtime output-tampering attack; no static producer', description: 'Tamper with model outputs in transit.' },
  { id: 'ML10', title: 'Model Poisoning',            description: 'Malicious modifications to model parameters.' },
];

import { isAiContextFinding } from '../ai-context.js';

export function mapFinding(finding) {
  const ids = new Set();
  const owasp = String(finding.owasp || '').replace(/^(ASI)-(\d+)/i, '$1$2').toUpperCase();
  const cat = finding.category || '';
  const rule = (finding.rule || '').toLowerCase();
  const title = (finding.title || '').toLowerCase();
  const text = `${rule} ${title}`;
  const aiCtx = isAiContextFinding(finding);

  if (/adversarial|prompt.?inject|jailbreak/.test(text) || owasp === 'ASI01') ids.add('ML01');
  if (owasp === 'ASI06' || /poison|tamper|rag\b|embedding|memory/.test(text)) { ids.add('ML02'); ids.add('ML10'); }
  if (/inversion|extract.?training/.test(text)) ids.add('ML03');
  if (/membership.?inference/.test(text)) ids.add('ML04');
  // METH-01: ML05's deterministic static producers are unauthenticated
  // model-serving / public artifact-store exposure findings (model theft
  // surface), not the word "theft" in a description the mapper never tests.
  if (/model.?(?:theft|steal|exfil)|weights.?leak/.test(text)
    || rule.includes('ai_infra_unauthenticated_exposure')
    || rule.includes('ai_iac_public_artifact_store')
    || /unauthenticated.*(?:inference|model serving|artifact)|public.*(?:artifact|model).*(?:store|storage|bucket)/.test(text)) ids.add('ML05');
  if ((cat === 'supply-chain' && aiCtx) || (cat === 'deps' && aiCtx) || owasp === 'ASI04' || /model|dataset|pickle|torch|huggingface|safetensors/.test(text)) ids.add('ML06');
  // Negative lookbehind: "from_pretrained" (Hugging Face loading API in
  // unpinned-download titles) must not masquerade as pretraining — that
  // substring accident flagged ML07 40x on SecGPT (v2.1.0 E2E defect).
  if (/(?<!from_)pretrain|fine.?tune.?backdoor|transfer.?learn/.test(text)) ids.add('ML07');
  if (/feedback.?loop|skew/.test(text)) ids.add('ML08');
  if (/output.?integrity|response.?tamper/.test(text)) ids.add('ML09');

  return [...ids];
}
