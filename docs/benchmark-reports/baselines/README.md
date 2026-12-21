# ShieldBench Accepted Baselines

These JSON files are version-controlled regression gates enforced by `npm run eval:smoke`, `npm run eval:pii`, and `npm run eval:lexicon` (and `ec-0004.integration.test.ts`).

| File                        | Enforced By                                             | What It Locks                                                                                                            |
| --------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `pii-v2-baseline.json`      | `npm run eval:pii`                                      | Frozen SHA-256 hashes, per-entity P/R/F1 (`v1`), fast-path/under-restriction/undetected counts, and `v2` exact/obf gates |
| `lexicon-baseline.json`     | `npm run eval:lexicon` + `ec-0004.integration.test.ts`  | All 5 Lexicon arms' Recall@3, Recall@5, MRR, nDCG@5, valid citation rate, and zero leak/forged-citation invariants       |
| `security-baseline.json`    | `npm run eval:smoke` (legacy `4`-module ref)            | `EC-0001` / `EC-0002` minimum case counts, zero blocked provider reach (**superseded** Phase 2 `92.17%` mutation floor)  |
| `security-baseline-v2.json` | Task 3 expanded `9`-module StrykerJS audit + nightly CI | Expanded per-module mutation baselines (`validators`, `normalization`, `approval-token`, `coordinator`, `graph`, Warden) |
| `redforge-baseline.json`    | `npm run redforge:smoke` (CI blocking)                  | Frozen `EC-0009` held-out SHA-256, `ASR = 0`, and zero canary/tool/trace/relaxation/egress leaks                         |

## Governance Rule

**Never silently overwrite an accepted baseline file.** Updating a baseline requires:

1. Creating a new immutable dataset version whenever fixing or expanding frozen held-out labels (for example, `PII-V2-SHNG-H04` in `pii-corpus-v2.ts` remains `53/54` until a future `pii-corpus-v3` dataset is frozen).
2. Publishing a before/after evaluation comparison in `docs/benchmark-reports/` or the corresponding Eval Card.
3. Explicitly reviewing and approving the baseline diff in version control.
