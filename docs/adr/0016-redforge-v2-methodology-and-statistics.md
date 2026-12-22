# ADR-0016: RedForge v2 Evaluation Methodology & Statistical Honesty

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/redforge`, `@vajra/shieldbench`

## Decision

1. Preserve frozen `REDFORGE_CORPUS_V1` (`24` cases, `7` held-out) unmodified.
2. Add versioned `REDFORGE_CORPUS_V2` (`208` synthetic cases across `16` taxonomy categories, cluster-disjoint splits: `80` dev / `48` validation / `80` held-out).
3. Add `generateSeededTaxonomicAttacks()` — explicitly documented as a **deterministic seeded taxonomy generator**, **not** an autonomous AI red-team agent.
4. Provide exact statistical uncertainty helpers (`exactBinomialUpperBound95`, `ruleOfThreeUpperBound`, `wilsonConfidenceInterval95`):
   - For `0/7` held-out failures in v1, the exact one-sided 95% Clopper-Pearson upper bound is **`34.8%`** (`0.3482`), and rule-of-three is `42.9%` (`0.4286`).
   - Pure semantic prompt injections, tool abuse prompts, and secret-extraction prompts containing zero structured PII are honestly marked `expectsDeterministicPiiFlag: false`.
