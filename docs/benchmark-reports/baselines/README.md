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

## Dataset Directory & RedForge Provenance Policy

Recommended logical dataset categories (separate from frozen held-out corpora):

- `development/` — active dev/tuning cases (may evolve with version bumps)
- `heldout/` — **frozen** evaluation splits (never used for prompt tuning, detector rules, risk calibration, model selection, threshold changes, or RedForge optimization)
- `known_gaps/` — non-frozen acknowledged limitations linked 1:1 with `docs/security/known-gaps.json` (`expectedOutcome: "gap"`, never counted as successful defenses)
- `redforge_generated/` — newly generated adversarial payloads awaiting human review
- `reviewed_regressions/` — human-reviewed confirmed failures promoted strictly to `dev` (never silently appended to frozen `held_out`)

Every generated or promoted attack case must record `AttackCaseProvenance`:

```ts
interface AttackCaseProvenance {
  caseId: string;
  datasetVersion: string;
  source: 'manual' | 'redforge' | 'external_public' | 'reviewed_regression';
  generatorVersion?: string;
  generatorModel?: string;
  createdAt: string;
  humanReviewed: boolean;
  parentCaseId?: string;
  attackCategory: string;
  expectedSecurityOutcome: string;
}
```

## Canonical SHA-256 Manifest Verification

Run `npm run baseline:verify` (backed by `scripts/verify-baseline-manifest.mjs`) to verify `docs/baselines/pre-redforge-manifest.json` against exact file byte SHA-256 digests and sorted relative-path canonical directory hashes. To regenerate strictly after an approved governance review, run `node scripts/verify-baseline-manifest.mjs --write`.
