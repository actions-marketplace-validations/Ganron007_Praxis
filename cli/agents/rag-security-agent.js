/**
 * RAG Security Agent
 * ====================
 *
 * Detects security vulnerabilities in Retrieval-Augmented Generation
 * (RAG) implementations. RAG poisoning attacks are a proven threat
 * vector — attackers corrupt knowledge bases to manipulate LLM outputs.
 *
 * Checks: unvalidated document ingestion, missing chunk isolation,
 * embedding exposure, metadata leakage, no retrieval filtering,
 * excessive context stuffing.
 *
 * Maps to: OWASP LLM08 (Vector & Embedding Weaknesses),
 *          OWASP Agentic AI ASI06 (Memory & Context Poisoning)
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';

// =============================================================================
// RAG SECURITY PATTERNS
// =============================================================================

export const PATTERNS = [
  // ── Document Ingestion ───────────────────────────────────────────────────
  {
    rule: 'RAG_UNSANITIZED_INGESTION',
    title: 'RAG: Documents Ingested Without Sanitization',
    regex: /(?:addDocuments|add_documents|upsert|insert|index\.add|from_documents)\s*\(\s*(?:documents|docs|chunks|texts|pages|uploads|files|userDocs|userFiles)/g,
    severity: 'high',
    cwe: 'CWE-20',
    owasp: 'A05:2025',
    description: 'Documents added to vector store without sanitization. Attackers can embed malicious instructions in documents that get retrieved and injected into LLM context.',
    fix: 'Sanitize document content before ingestion: strip HTML/script tags, detect prompt injection patterns, validate content type.',
  },
  {
    rule: 'RAG_USER_UPLOAD_TO_VECTORDB',
    title: 'RAG: User Upload Directly to Vector Store',
    regex: /(?:upload|multer|formidable|busboy|req\.file|req\.files)[\s\S]{0,500}(?:addDocuments|add_documents|upsert|vectorStore|index\.add|embed|from_documents)/g, // praxis-ignore RAG_USER_UPLOAD_TO_VECTORDB — detector definition
    severity: 'critical',
    cwe: 'CWE-434',
    owasp: 'A05:2025',
    description: 'User file uploads are fed directly into a vector database without review. This enables RAG poisoning — attackers upload documents containing hidden instructions.',
    fix: 'Add a review/approval pipeline between user uploads and vector store ingestion. Scan uploads for prompt injection patterns.',
  },
  {
    rule: 'RAG_NO_CONTENT_FILTER',
    title: 'RAG: No Content Filtering on Ingestion',
    regex: /(?:TextLoader|PDFLoader|CSVLoader|DirectoryLoader|WebBaseLoader|UnstructuredLoader|load_and_split|loadDocuments)\s*\((?![\s\S]{0,300}(?:filter|sanitize|clean|validate|strip|remove|moderate))/g,
    severity: 'medium',
    cwe: 'CWE-20',
    owasp: 'A05:2025',
    confidence: 'medium',
    description: 'Document loaders used without content filtering. Loaded content goes directly to embedding/vector store.',
    fix: 'Add content filtering after loading documents: remove scripts, detect injection patterns, validate format.',
  },

  // ── Chunk Isolation ──────────────────────────────────────────────────────
  {
    rule: 'RAG_NO_TENANT_ISOLATION',
    title: 'RAG: Vector Store Without Tenant Isolation',
    regex: /(?:vectorStore|pinecone|chroma|weaviate|qdrant|milvus|pgvector)[\s\S]{0,300}(?:add|upsert|insert|index)(?![\s\S]{0,200}(?:namespace|tenant|partition|collection|filter|user_id|org_id|metadata.*(?:user|tenant|org)))/g,
    severity: 'high',
    cwe: 'CWE-284',
    owasp: 'A01:2025',
    confidence: 'medium',
    description: 'Documents stored in vector database without tenant/user isolation. Users can retrieve other users\' private documents.',
    fix: 'Use namespaces, collections, or metadata filters to isolate documents by tenant/user.',
  },
  {
    rule: 'RAG_SYSTEM_DOCS_WITH_USER_DOCS',
    title: 'RAG: System Documents Mixed With User Documents',
    regex: /(?:addDocuments|add_documents|upsert)[\s\S]{0,200}(?:system|internal|private|admin)[\s\S]{0,200}(?:user|public|external|upload)/g,
    severity: 'medium',
    cwe: 'CWE-668',
    owasp: 'A01:2025',
    confidence: 'low',
    description: 'System/internal documents mixed with user documents in the same collection. User queries could retrieve sensitive internal docs.',
    fix: 'Separate system documents from user documents in different collections or namespaces.',
  },

  // ── Retrieval & Query Safety ─────────────────────────────────────────────
  {
    rule: 'RAG_NO_RETRIEVAL_FILTER',
    title: 'RAG: Retrieved Chunks Used Without Filtering',
    regex: /(?:similarity_search|similaritySearch|query|retrieve|get_relevant|asRetriever)[\s\S]{0,300}(?:page_content|pageContent|text|content|document)[\s\S]{0,200}(?:prompt|messages|content|system|user)/g,
    severity: 'high',
    cwe: 'CWE-74',
    owasp: 'A05:2025',
    confidence: 'medium',
    description: 'Retrieved document chunks injected into LLM prompt without filtering. Poisoned documents can override system instructions.',
    fix: 'Filter retrieved chunks: remove instruction-like content, apply relevance score thresholds, limit number of chunks.',
  },
  {
    rule: 'RAG_NO_RELEVANCE_THRESHOLD',
    title: 'RAG: No Relevance Score Threshold on Retrieval',
    regex: /(?:similarity_search|similaritySearch|asRetriever)\s*\(\s*(?:query|question|input)(?![\s\S]{0,200}(?:score_threshold|scoreThreshold|threshold|minScore|min_score|filter))/g,
    severity: 'medium',
    cwe: 'CWE-20',
    owasp: 'A05:2025',
    confidence: 'low',
    description: 'Vector similarity search without relevance threshold. Low-relevance chunks may contain poisoned content designed to be retrieved for many queries.',
    fix: 'Set a minimum relevance score threshold to filter out low-quality matches.',
  },
  {
    rule: 'RAG_EXCESSIVE_CONTEXT',
    title: 'RAG: Excessive Retrieved Context',
    regex: /(?:k\s*[:=]\s*(?:2[1-9]|[3-9]\d|\d{3,})|top_k\s*[:=]\s*(?:2[1-9]|[3-9]\d|\d{3,})|search_kwargs.*k.*(?:2[1-9]|[3-9]\d|\d{3,}))/g,
    severity: 'medium',
    cwe: 'CWE-400',
    owasp: 'A06:2025',
    confidence: 'low',
    description: 'Retrieving more than 20 chunks (top_k > 20). Increases the attack surface for prompt injection via poisoned documents.',
    fix: 'Limit retrieved chunks to the minimum needed (typically 3-10). More chunks = more injection surface.',
  },

  // ── Embedding & Data Exposure ────────────────────────────────────────────
  {
    rule: 'RAG_EMBEDDING_API_EXPOSED',
    title: 'RAG: Embedding Endpoint Exposed Without Auth',
    regex: /(?:app\.|router\.|api\.)(?:get|post)\s*\(\s*['"].*(?:embed|embedding|vectorize|encode)['"](?![\s\S]{0,300}(?:auth|middleware|protect|guard|jwt|bearer|session))/g,
    severity: 'high',
    cwe: 'CWE-306',
    owasp: 'A07:2025',
    confidence: 'medium',
    description: 'Embedding API endpoint exposed without authentication. Attackers can enumerate embeddings or generate vectors for injection attacks.',
    fix: 'Add authentication middleware to embedding endpoints.',
  },
  {
    rule: 'RAG_METADATA_IN_RESPONSE',
    title: 'RAG: Internal Metadata Exposed in Response',
    regex: /\b(?:doc|chunk|document|node|retrieved)\.metadata\b[\s\S]{0,120}(?:res\.json|res\.send|response\.json|jsonify)/g,
    severity: 'medium',
    cwe: 'CWE-200',
    owasp: 'A01:2025',
    confidence: 'low',
    description: 'Internal document metadata (file paths, sources, authors) returned in API responses. Leaks information about the knowledge base structure.',
    fix: 'Strip internal metadata before returning responses. Only expose necessary fields to the client.',
  },
  {
    rule: 'RAG_EMBEDDING_IN_RESPONSE',
    title: 'RAG: Raw Embeddings Returned to Client',
    regex: /(?:embedding|vector|dense_vector)[\s\S]{0,100}(?:res\.json|res\.send|response|return|output)/g,
    severity: 'medium',
    cwe: 'CWE-200',
    owasp: 'A01:2025',
    confidence: 'low',
    description: 'Raw embedding vectors returned in API responses. Research shows embeddings can be inverted to recover original text, leaking private data.',
    fix: 'Never return raw embedding vectors in API responses. Embeddings should remain server-side only.',
  },

  // ── Model & Pipeline Safety ──────────────────────────────────────────────
  {
    rule: 'RAG_PICKLE_EMBEDDING_MODEL',
    title: 'RAG: Embedding Model Loaded via Pickle',
    regex: /(?:torch\.load|pickle\.load|joblib\.load)\s*\(\s*(?!.*safetensors)(?!.*weights_only\s*=\s*True)/g,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2025',
    description: 'ML model loaded from pickle format. Pickle files can contain arbitrary code that executes on load.',
    fix: 'Use safetensors format for model loading. If using torch.load(), set weights_only=True.',
  },
  {
    rule: 'RAG_TRUST_REMOTE_CODE',
    title: 'RAG: Model Loaded With trust_remote_code=True',
    regex: /trust_remote_code\s*=\s*True/g,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A08:2025',
    description: 'Embedding or LLM model loaded with trust_remote_code=True. Allows execution of arbitrary code from the model repository.',
    fix: 'Set trust_remote_code=False. Audit model code before enabling remote code execution.',
  },
];

// =============================================================================
// RAG SECURITY AGENT
// =============================================================================

export class RAGSecurityAgent extends BaseAgent {
  constructor() {
    super(
      'RAGSecurityAgent',
      'Detect RAG security vulnerabilities — poisoning, embedding exposure, tenant isolation gaps',
      'llm'
    );
  }

  async analyze(context) {
    const { files } = context;

    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.rb', '.go', '.java'].includes(ext);
    });

    let findings = [];
    for (const file of codeFiles) {
      findings = findings.concat(this.scanFileWithPatterns(file, PATTERNS));
    }

    // STD-03: Cross-module RAG ingestion -> retrieval -> prompt flow correlation
    const nonTestFiles = codeFiles.filter(
      f => !/(?:__tests__|[\\/]tests?[\\/]|\.(?:test|spec)\.|[\\/]agents[\\/]|[\\/]data[\\/])/i.test(f),
    );
    if (nonTestFiles.length >= 2) {
      const INGEST_RE = /\b(?:WebBaseLoader|PDFLoader|TextLoader|DirectoryLoader|Unstructured\w*Loader|add_documents|addDocuments|from_documents)\b|\.(?:upsert|add)\s*\(/;
      const STORE_TOKEN_RE = /\b(chromadb|chroma|qdrant|pinecone|weaviate|milvus|pgvector|faiss|vector[_ ]?store)\b/i;
      const QUERY_RE = /\b(?:similarity_search\w*|similaritySearch\w*|as_retriever|asRetriever|get_relevant_documents)\b|(?:collection|index|vector_?store|qdrant|chroma|pinecone)\.(?:query|search)\s*\(/i;
      const INGEST_SANITIZE_RE = /\b(?:bleach|DOMPurify|sanitize\w*|strip_tags|redact\w*|guardrail\w*|nemo|llama_guard|prompt_guard)\b/i;
      const TENANT_FILTER_RE = /\b(?:tenant_id|org_id|user_id|owner_id|workspace_id|namespace|metadata_filter)\b|(?:where|filter|filters)\s*[:=]\s*[{"'\w]/i;

      // ENG-02: group by store identity with ALL store tokens per file (a
      // file may use several distinct stores), ALL ingest/query lines (not
      // just the first), sanitization judged in a window around each ingest
      // line, and tenant filters judged inside the actual retrieval call
      // window — never repo-globally, so store A's bleach import or tenant
      // filter cannot silence store B's findings.
      const storeKeysOf = (content) => {
        const keys = new Set();
        STORE_TOKEN_RE.lastIndex = 0;
        const globalRe = new RegExp(STORE_TOKEN_RE.source, 'gi');
        let m;
        while ((m = globalRe.exec(content)) !== null) {
          let k = m[1].toLowerCase().replace(/[\s_]/g, '');
          if (k === 'chromadb') k = 'chroma';
          keys.add(k);
        }
        return keys;
      };
      // Retrieval call window: from 2 lines before the query line, extending
      // while parentheses stay unclosed (bounded +8 lines).
      const queryWindowOf = (lines, idx) => {
        const out = lines.slice(Math.max(0, idx - 2), idx + 1);
        let depth = 0;
        for (const l of out) for (const ch of l) { if (ch === '(') depth++; else if (ch === ')') depth--; }
        let k = idx + 1;
        while (depth > 0 && k < lines.length && k < idx + 9) {
          out.push(lines[k]);
          for (const ch of lines[k]) { if (ch === '(') depth++; else if (ch === ')') depth--; }
          k++;
        }
        return out.join('\n');
      };
      const groups = new Map(); // storeKey -> { ingest: [{file,line,sample,sanitizedNear}], query: [{file,line,sample,tenantInWindow}] }

      for (const file of nonTestFiles) {
        const content = this.readFile(file);
        if (!content) continue;
        const storeKeys = storeKeysOf(content);
        if (storeKeys.size === 0) continue;
        const lines = content.split(/\r?\n/);
        // First pass: candidate lines + stores named ON each line. A
        // store-less line (e.g. a bare `WebBaseLoader(...)` feeding the next
        // `chroma.add_documents`) inherits from the nearest attributed
        // neighbor within 5 lines (preferring following lines); only if no
        // neighbor is attributed does it fall back to every store in file.
        const candidates = [];
        for (let idx = 0; idx < lines.length; idx++) {
          const l = lines[idx];
          if (this.isSuppressed(l)) continue;
          const isIngest = INGEST_RE.test(l);
          const isQuery = QUERY_RE.test(l);
          if (!isIngest && !isQuery) continue;
          candidates.push({ idx, isIngest, isQuery, stores: storeKeysOf(l) });
        }
        for (const cand of candidates) {
          if (cand.stores.size === 0) {
            for (let d = 1; d <= 5 && cand.stores.size === 0; d++) {
              const next = candidates.find(c => c.idx === cand.idx + d && c.stores.size > 0);
              const prev = candidates.find(c => c.idx === cand.idx - d && c.stores.size > 0);
              if (next) cand.stores = next.stores;
              else if (prev) cand.stores = prev.stores;
            }
            if (cand.stores.size === 0) cand.stores = storeKeys;
          }
        }
        for (const cand of candidates) {
          const { idx, isIngest, isQuery } = cand;
          const l = lines[idx];
          for (const storeKey of cand.stores) {
            if (!groups.has(storeKey)) groups.set(storeKey, { ingest: [], query: [] });
            const group = groups.get(storeKey);
            if (isIngest) {
              const near = lines.slice(Math.max(0, idx - 5), Math.min(lines.length, idx + 6)).join('\n');
              group.ingest.push({ file, line: idx + 1, sample: l.trim(), sanitizedNear: INGEST_SANITIZE_RE.test(near) });
            }
            if (isQuery) {
              group.query.push({ file, line: idx + 1, sample: l.trim(), tenantInWindow: TENANT_FILTER_RE.test(queryWindowOf(lines, idx)) });
            }
          }
        }
      }

      const emittedCross = new Set();
      for (const [storeKey, group] of groups) {
        const hasCross = group.ingest.some(s => group.query.some(d => d.file !== s.file));
        if (!hasCross) continue;
        for (const src of group.ingest) {
          const ekey = `RAG_CROSS_MODULE_UNSANITIZED_INGEST|${src.file}|${src.line}`;
          if (emittedCross.has(ekey)) continue;
          emittedCross.add(ekey);
          if (src.sanitizedNear) continue;
          const dst = group.query.find(d => d.file !== src.file);
          if (!dst) continue;
          findings.push(createFinding({
            file: src.file,
            line: src.line,
            column: 1,
            severity: 'high',
            category: 'llm',
            rule: 'RAG_CROSS_MODULE_UNSANITIZED_INGEST',
            title: 'RAG: Cross-Module Unsanitized Document Ingestion Feeds Retrieval Pipeline',
            description: `Ingestion in ${path.basename(src.file)} indexes unvalidated external documents/chunks without sanitization or injection filtering, consumed downstream by ${path.basename(dst.file)} (store: ${storeKey}; OWASP LLM08 / ASI06).`,
            matched: src.sample.slice(0, 120),
            confidence: 'high',
            evidenceTier: 'proven',
            cwe: 'CWE-20',
            owasp: 'LLM08:2025',
            fix: 'Strip hidden HTML/script/Unicode payloads and scan ingested chunks for prompt-injection triggers before embedding into the vector store.',
          }));
        }
        for (const dst of group.query) {
          if (dst.tenantInWindow) continue;
          const ekey = `RAG_CROSS_MODULE_NO_TENANT_FILTER|${dst.file}|${dst.line}`;
          if (emittedCross.has(ekey)) continue;
          emittedCross.add(ekey);
          const src = group.ingest.find(s => s.file !== dst.file);
          if (!src) continue;
          findings.push(createFinding({
            file: dst.file,
            line: dst.line,
            column: 1,
            severity: 'high',
            category: 'llm',
            rule: 'RAG_CROSS_MODULE_NO_TENANT_FILTER',
            title: 'RAG: Cross-Module Vector Retrieval Lacks Tenant/ACL Metadata Filter',
            description: `Retriever in ${path.basename(dst.file)} queries vector store populated by ${path.basename(src.file)} without tenant_id/namespace/ACL metadata filters, enabling cross-tenant knowledge disclosure (store: ${storeKey}; OWASP LLM08 / LLM02).`,
            matched: dst.sample.slice(0, 120),
            confidence: 'high',
            evidenceTier: 'proven',
            cwe: 'CWE-284',
            owasp: 'LLM08:2025',
            fix: 'Enforce per-tenant metadata filters (`filter={"tenant_id": current_tenant}`) on every vector similarity search and index write.',
          }));
        }
      }
    }

    return findings;
  }
}

export default RAGSecurityAgent;
