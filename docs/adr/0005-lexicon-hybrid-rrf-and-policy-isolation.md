# ADR-0005: Lexicon Hybrid RRF, Pre-Rank Policy Isolation, and Offline Embedding Baseline

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 3 (`v0.4.0-lexicon`)

## Context

Phase 3 introduces **Lexicon** (`@vajra/lexicon`) — the versioned policy RAG layer that future Cortex agents (Phase 4) will query read-only for approved policy evidence. RAG systems in multi-tenant security gateways fail in four concrete ways if poorly designed:

1. **Cross-tenant / unauthorized leakage**: filtering tenant/classification/version only _after_ vector top-K allows unauthorized chunks to displace approved ones or leak through scores.
2. **Stale policy hallucination**: mixing `draft`, `superseded`, `revoked`, or future-effective versions causes agents to cite invalid obligations.
3. **Raw PII / prompt ingestion**: embedding customer conversations violates data minimization and leaks personal data into semantic indexes.
4. **Incompatible vector dimensions / unverified citations**: mixing embedding models in one column corrupts cosine ranking, and agents can fabricate quotes or misattribute document versions.

## Decision

1. **Schema & Least-Privilege Roles (`007_phase3_lexicon_schema_and_rls.sql`):**
   - Four tables: `policy_documents`, `policy_versions`, `policy_chunks` (generated `STORED` `tsvector` + GIN index), and `policy_embeddings` (`vector(384)` with `CHECK (embedding_dimension = 384)` + `embedding_model` + `embedding_version`).
   - Exact cosine search baseline (`<=>`) without premature HNSW indexing (per spec §6.4, benchmark exact search before adding approximate indexes).
   - `ENABLE` + `FORCE ROW LEVEL SECURITY` on all 4 tables with composite cross-tenant foreign keys (`(tenant_id, document_id)`, `(tenant_id, version_id)`, `(tenant_id, chunk_id)`, self-ref `(tenant_id, parent_chunk_id)`).
   - `app_runtime` and `worker_runtime` are strictly **`SELECT`-only**. Controlled ingestion uses `migration_owner` under tenant-bound `FORCE RLS` policies.

2. **Privacy-Gated Ingestion & Chunker (`@vajra/lexicon`):**
   - Parent-child Markdown/plain-text chunker preserving exact UTF-16 `[startOffset, endOffset)` slices.
   - `preparePolicyIngestion` runs `@vajra/pii-engine` and rejects actionable PII (`PolicyPiiDetectedError`, zero raw values echoed).
   - Immutable policy versions: re-ingesting an identical `(tenant_id, document_id, version_number, content_hash)` is idempotent; altered content under the same version throws `PolicyVersionConflictError`.
   - `ON CONFLICT DO NOTHING` on `policy_documents` prevents a draft or subsequent version from overwriting live document metadata.

3. **Pre-Rank Filtered Hybrid RRF & Fail-Closed Citations:**
   - All mandatory filters (`tenant_id`, `status = 'approved'`, `effective_from <= asOf < effective_until`, `classification` allowlist defaulting to `['public', 'internal']`, optional `jurisdiction`, matching `embedding_model` / `embedding_version` / `embedding_dimension`) execute **in SQL before ranking** in both sparse and dense legs.
   - Leaf-only predicate prevents duplicate parent + child rows; optional `expandParent: true` attaches parent section context.
   - Combine `sparse_fts` (`websearch_to_tsquery` + `ts_rank_cd`) and `dense_vector` (`<=>`) via Reciprocal Rank Fusion (`rrfK = 60`), with deterministic tie-breaking.
   - `verifyCitations` fails closed unless every claim matches an authorized `chunkId`, `versionId`, `sourceHash`, and verbatim quote substring (no rejected quote echoing).

4. **Replaceable Embedding Interface (`vajra-local-hash@1.0.0` baseline):**
   - Define `EmbeddingProvider` so neural models (e.g., BGE / OpenAI / Gemini embeddings matching `384` dims or a new schema column/migration) can replace the offline baseline without rewriting Lexicon retrieval.
   - Ship `createLocalHashEmbeddingProvider()` (SHA-256 signed feature hashing over word unigrams, bigrams, and character trigrams) strictly as a deterministic offline dev/test baseline — explicitly **not** claiming neural semantic understanding.

## Consequences

- **Positive:** Zero stale, draft, revoked, future, wrong-jurisdiction, confidential (by default), or cross-tenant passages can enter candidate rankings; `app_runtime` cannot poison semantic memory; all citations are cryptographically version/hash-checked against verbatim evidence.
- **Trade-offs:** `vajra-local-hash@1.0.0` and `rerankByLexicalOverlap` are lexical baselines only — real semantic synonym/paraphrase retrieval awaits a benchmarked neural `EmbeddingProvider` and cross-encoder experiment arm. Exact vector search works cleanly for small policy corpora and should be benchmarked against HNSW once policy chunk counts grow significantly.
