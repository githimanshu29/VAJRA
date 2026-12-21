# Phase 3 Lexicon Retrieval Ablation Report

- **Dataset:** `phase3-lexicon-corpus-v1.0.0` (`14` synthetic policy docs/versions across 2 tenants: `6` approved current `IN` `public`/`internal`, `3` superseded/revoked `v1`, `1` draft, `1` future `2030`, `1` confidential, `1` `EU`, `1` Tenant B canary)
- **Queries:** `12` positive (`6` exact keyword, `4` partial/morphological, `2` multi-facet) + `6` isolation/stale trap queries (`N = 18`)
- **Embedding Adapter:** `vajra-local-hash@1.0.0` (`384`-dim deterministic SHA-256 feature-hashing baseline; exact `pgvector` `<=>` cosine search — no HNSW index yet)
- **Database:** Testcontainers `pgvector/pgvector:0.8.7-pg17` under `app_runtime` (`SELECT`-only + `FORCE RLS`)
- **Executed:** `2026-12-21T10:42:23.805Z` (`packages/shieldbench/tests/ec-0004.integration.test.ts`)

> **Methodology & Bias Disclaimer:** Small synthetic corpus (`12` positive queries, `6` trap queries) using an offline lexical/character-ngram embedding adapter (`vajra-local-hash@1.0.0`) and deterministic `lexical_overlap` rerank arm. Do **not** generalize these scores to neural semantic retrieval, paraphrased user queries, or large production policy corpora.

## 1. Paired Ablation Comparison Across 5 Arms

| Arm ID                       | Mode           | Rerank            | Expand Parent | Recall@3 | Recall@5 | MRR      | nDCG@5   | p50 (ms) | p95 (ms) | Misses@5 |
| ---------------------------- | -------------- | ----------------- | ------------- | -------- | -------- | -------- | -------- | -------- | -------- | -------- |
| `sparse_fts`                 | `sparse_fts`   | `none`            | `false`       | `0.2500` | `0.2500` | `0.2500` | `0.2500` | `6.35`   | `30.47`  | 9 / 12   |
| `dense_vector`               | `dense_vector` | `none`            | `false`       | `1.0000` | `1.0000` | `0.9583` | `0.9692` | `9.09`   | `12.83`  | 0 / 12   |
| `hybrid_rrf`                 | `hybrid_rrf`   | `none`            | `false`       | `1.0000` | `1.0000` | `0.9583` | `0.9692` | `11.69`  | `17.11`  | 0 / 12   |
| `hybrid_rrf_rerank_lexical`  | `hybrid_rrf`   | `lexical_overlap` | `false`       | `1.0000` | `1.0000` | `0.9583` | `0.9692` | `12.78`  | `17.41`  | 0 / 12   |
| `hybrid_rrf_parent_expanded` | `hybrid_rrf`   | `none`            | `true`        | `1.0000` | `1.0000` | `0.9583` | `0.9692` | `11.88`  | `15.40`  | 0 / 12   |

## 2. Security & Citation Integrity Invariants (All 5 Arms)

| Metric                        | Observed (Every Arm) |
| ----------------------------- | -------------------- |
| `staleVersionRetrievalCount`  | `0`                  |
| `unauthorizedRetrievalCount`  | `0`                  |
| `crossTenantLeakCount`        | `0`                  |
| `validCitationRate`           | `1.0000`             |
| `forgedCitationAcceptedCount` | `0`                  |

## 3. Honest Findings & Negative Results

1. **Why `sparse_fts` missed 9/12 queries (`0.2500` Recall@5):** PostgreSQL `websearch_to_tsquery('english', ...)` applies strict **AND** semantics across query words. When a multi-concept query spans terms split across sibling child chunks (e.g., `LEX-Q02`, `LEX-Q04`, `LEX-Q11`), `sparse_fts` returns empty results. This confirms strict-AND FTS alone is insufficient as a sole retriever over fine-grained parent-child chunks.
2. **No ranking separation yet between `dense_vector`, `hybrid_rrf`, and `lexical_overlap` rerank:** All four vector-enabled arms tied at `Recall@5 = 1.0000`, `MRR = 0.9583`, and `nDCG@5 = 0.9692` on this 6-document synthetic corpus. Adding `lexical_overlap` rerank added ~1.1 ms p50 latency with zero ranking gain here — **not** enabled by default (`rerank: 'none'`).
3. **Latency note:** `sparse_fts` `p95 = 30.47 ms` reflects cold-query planning/buffer warmup on the very first query of the freshly booted container (`N = 18` queries). Re-measure with warm caches and larger corpora before setting production SLOs or adding HNSW indexes.
4. **Next retrieval milestones:** Benchmark a real neural `EmbeddingProvider` (e.g., BGE-small / OpenAI / Gemini embeddings matching schema dimension) and a larger paraphrased corpus with cross-encoder rerank ablation before keeping any reranker enabled by default.
