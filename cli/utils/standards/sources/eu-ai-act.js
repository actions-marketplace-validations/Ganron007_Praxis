/**
 * EU AI Act (Regulation (EU) 2024/1689).
 * https://eur-lex.europa.eu/eli/reg/2024/1689/oj
 *
 * Control text authored by Praxis from the public text of the Regulation
 * (EUR-Lex). For static analysis we tag findings against the cybersecurity,
 * transparency, data-governance, oversight, and post-market monitoring
 * obligations most relevant to code-level signals.
 */

export const name = 'eu-ai-act';
export const version = '2024/1689';
export const title = 'EU AI Act';
export const description = 'Regulation laying down harmonised rules on artificial intelligence in the EU.';
export const url = 'https://eur-lex.europa.eu/eli/reg/2024/1689/oj';

export const controls = [
  { id: 'Art.5',   title: 'Prohibited AI practices', detectable: false, reason: 'Prohibited-use intent is not statically assessable', description: 'Subliminal/manipulative techniques, exploitative, social scoring, and similar prohibited uses (Art. 5(1)(a)-(h)).' },
  { id: 'Art.9',   title: 'Risk management system',                   description: 'Continuous risk management for high-risk systems covering identification, analysis, mitigation, and testing (Art. 9).' },
  { id: 'Art.10',  title: 'Data and data governance',                 description: 'Training/validation data must meet quality, integrity, and relevance criteria; governance for bias and gaps (Art. 10).' },
  { id: 'Art.11',  title: 'Technical documentation',                  description: 'Documentation demonstrating compliance with high-risk requirements before and during market placement (Art. 11, Annex IV).' },
  { id: 'Art.12',  title: 'Record keeping / logging',                 description: 'Automatic logging of system events sufficient for post-market traceability and oversight (Art. 12).' },
  { id: 'Art.13',  title: 'Transparency to deployers',                description: 'High-risk AI must be designed for transparent operation; instructions for use (Art. 13).' },
  { id: 'Art.14',  title: 'Human oversight',                          description: 'Effective oversight by natural persons during AI use; intervention and override capability (Art. 14).' },
  { id: 'Art.15',  title: 'Accuracy, robustness and cybersecurity',   description: 'AI systems must be resilient against errors, faults, and adversarial manipulation (Art. 15).' },
  { id: 'Art.17',  title: 'Quality management system',                description: 'Provider QMS covering design control, verification, data management, and post-market monitoring (Art. 17).' },
  { id: 'Art.25',  title: 'Responsibilities along the value chain',   description: 'Obligations distributed among providers, deployers, importers, and distributors (Art. 25).' },
  { id: 'Art.26',  title: 'Obligations of deployers', detectable: false, reason: 'Deployer conduct; not statically assessable', description: 'Deployers must use high-risk systems per instructions, ensure input relevance, and monitor operation (Art. 26).' },
  { id: 'Art.27',  title: 'Fundamental rights impact assessment', detectable: false, reason: 'Organizational assessment; not statically assessable', description: 'Deployers of high-risk systems assess impact on fundamental rights before deployment (Art. 27).' },
  { id: 'Art.49',  title: 'Registration', detectable: false, reason: 'Registry filing; not statically assessable', description: 'High-risk systems registered in the EU database before market placement (Art. 49).' },
  { id: 'Art.50',  title: 'Transparency for GenAI / chatbots',        detectable: false, reason: 'User-facing disclosure behavior; no static producer', description: 'Disclose AI interaction; mark synthetic and deepfake content (Art. 50).' },
  { id: 'Art.53',  title: 'GPAI provider obligations',                description: 'General-purpose AI model documentation, copyright policy, training-data summary (Art. 53).' },
  { id: 'Art.55',  title: 'GPAI systemic-risk obligations',           description: 'Adversarial testing, incident reporting, and cybersecurity for systemic-risk models (Art. 55).' },
  { id: 'Art.72',  title: 'Post-market monitoring',                   description: 'Continuous monitoring of deployed AI for new risks; corrective action and incident reporting (Art. 72).' },
  { id: 'Art.73',  title: 'Reporting of serious incidents',           description: 'Serious incidents reported to market surveillance authorities, with investigations (Art. 73).' },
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

  // Art. 5 — prohibited-practice adjacent signals (deception, manipulation, social scoring)
  if (/social.?scor|subliminal|manipulat|deceptiv|emotion.?recogn/.test(text)) ids.add('Art.5');

  // Art. 9/10 — data governance, model/data/context poisoning, RAG content
  if (/poison|embedding|rag\b|retrieval|memory|dataset|load_dataset/.test(text)) {
    ids.add('Art.9'); ids.add('Art.10');
  }

  // Art. 11/17 — technical documentation / QMS evidence gaps
  // METH-01: match the model-card findings agents actually emit
  // (MODEL_FILE_NO_CARD / "without a model card"), not only "no model card".
  if (/model_file_(?:no|incomplete)_card|without a model card|incomplete model card|no.?model.?card|missing.?documentation|no.?readme/.test(text)) ids.add('Art.11');
  if (/unpinned|attestation|unsigned|integrity.?hash/.test(text)) ids.add('Art.17');

  // Art. 12 — logging / record keeping
  if (/no.?logging|no.?observability|telemetry|no.?audit.?log/.test(text)) ids.add('Art.12');

  // Art. 13 — transparency / opaqueness / system prompt leakage
  // METH-01: system-prompt exposure rules are the deterministic producers
  // (LLM_SYSTEM_PROMPT_CLIENT/SECRET, probe PI-006 "system prompt echo").
  if (/system.?prompt|prompt.?leak|opaqu|disclos|transparen/.test(text) || rule.includes('probe_pi-006')) ids.add('Art.13');

  // Art. 14 — human oversight / auto-approval / excessive agency
  if (owasp === 'ASI08' || owasp === 'ASI09' || /human.?oversight|auto.?accept|yolo|excessive.?agency|no.?approval|permissionless/.test(text)) ids.add('Art.14');

  // Art. 15 — accuracy/robustness/cybersecurity (AI/ML or agentic risk surfaces)
  if ((aiCtx && (cat === 'injection' || cat === 'auth' || cat === 'config' || cwe === 'CWE-94' || cwe === 'CWE-78' || cwe === 'CWE-502'))
      || (cat === 'supply-chain' && aiCtx)
      || /prompt.?inject|jailbreak|weights_only|from_pretrained/.test(text)
      || /^ASI0[1456]$/.test(owasp)) ids.add('Art.15');

  // Art. 25/26 — value chain, third-party components, deployer obligations
  if (/third.?party|supplier|vendor|deployer/.test(text) && ((cat === 'supply-chain' && aiCtx) || /mcp/.test(text))) ids.add('Art.25');

  // Art. 50 — GenAI/chatbot disclosure, synthetic content
  if (/chatbot|user.?facing|disclos|synthetic|deepfake/.test(text)) ids.add('Art.50');

  // Art. 53/55 — GPAI obligations, model provenance, systemic risk
  // METH-01: model/dataset provenance findings emit under category 'llm'
  // (ModelFileScanner/AiInfraInventoryAgent), not only 'supply-chain'.
  if (rule.includes('ai_model_unpinned_revision') || rule.includes('ai_torch_load_no_weights_only')
    || rule.includes('model_file_pickle_format') || /from_pretrained|load_dataset/.test(text)
    || ((cat === 'supply-chain' || cat === 'llm') && aiCtx && /(model|dataset|gpai|foundation|training.?data)/.test(text))) ids.add('Art.53');
  if (owasp === 'ASI10' || /systemic.?risk|capabilit|frontier/.test(text)) ids.add('Art.55');

  // Art. 72/73 — post-market monitoring / incident reporting / MCP runtime risk
  if (/mcp|tool.?poison/.test(text) || owasp === 'ASI07' || /post.?market|incident.?report|no.?monitoring/.test(text)) {
    ids.add('Art.72'); ids.add('Art.73');
  }

  return [...ids];
}
