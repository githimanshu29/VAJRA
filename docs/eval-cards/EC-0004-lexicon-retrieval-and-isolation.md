# Eval Card `EC-0004`: Lexicon Retrieval Ablations, Isolation & Citation Verification

- **Eval Card ID:** `EC-0004`
- **Status:** `Verified` _(Testcontainers `pgvector` run passed locally on `2026-12-21`)_
- **Phase / Release:** `Phase 3 (Slice 3D / v0.4.0-lexicon)`
- **Split Designation:** `Development` (synthetic policy ablation & security-filter verification)
- **Owner:** VAJRA Core Engineering

## Behavior / Requirement Tested

Verifies that `@vajra/lexicon` retrieves strictly authorized, current, approved policy evidence inside `app_runtime` `FORCE RLS` transactions across `sparse_fts`, `dense_vector`, `hybrid_rrf`, `lexical_overlap` rerank, and `expandParent` arms — while failing closed on forged citations and blocking stale, draft, future, confidential, wrong-jurisdiction, and cross-tenant passages before ranking.

## Threat or User Outcome

- Prevents cross-tenant policy leakage, stale/revoked rule citations, raw PII ingestion into RAG indexes, and hallucinated/tampered policy citations (`T-014` in `STRIDE.md`).

## Dataset Version & Corpus

- Dataset: `phase3-lexicon-corpus-v1.0.0` (`packages/shieldbench/src/datasets/lexicon-corpus-v1.ts`)
- Documents: `14` synthetic versioned Markdown entries (`6` active approved `IN`, `2` superseded `v1`, `1` revoked `v1`, `1` draft, `1` future `2030`, `1` confidential, `1` `EU`, `1` Tenant B canary)
- Queries: `12` positive + `6` isolation/stale trap queries

## Latest Verified Run

- Date: `2026-12-21T10:42:23.805Z`
- Command: `npx vitest run --config vitest.integration.config.ts packages/shieldbench/tests/ec-0004.integration.test.ts`
- Full table: [phase3-lexicon-ablation.md](../benchmark-reports/phase3-lexicon-ablation.md)
- Summary:
  - `sparse_fts`: `Recall@5 = 0.2500`, `MRR = 0.2500`, `nDCG@5 = 0.2500`, `p50 = 6.35 ms`, `p95 = 30.47 ms`
  - `dense_vector` / `hybrid_rrf` / `hybrid_rrf_rerank_lexical` / `hybrid_rrf_parent_expanded`: `Recall@3 = 1.0000`, `Recall@5 = 1.0000`, `MRR = 0.9583`, `nDCG@5 = 0.9692` (`p50 = 9.09–12.78 ms`)
  - All 5 arms: `staleVersionRetrievalCount = 0`, `unauthorizedRetrievalCount = 0`, `crossTenantLeakCount = 0`, `validCitationRate = 1.0000`, `forgedCitationAcceptedCount = 0`

## Limitations

- Small synthetic corpus (`N = 18`) with lexical SHA-256 feature-hash embeddings (`vajra-local-hash@1.0.0`), **not** neural semantic embeddings.
- Cold-cache single-container latencies are illustrative only — not production SLOs.
- Default `rerank` stays `'none'` because `lexical_overlap` added latency without ranking lift on this corpus.
- Note: `classifyLeakage()` was fixed once during initial Slice 3D verification because it had flagged approved `v2` docs sharing the same slug as `v1` trap docs; version IDs remain strictly verified.
