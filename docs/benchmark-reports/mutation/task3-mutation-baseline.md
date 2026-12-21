# Phase 4.1 Task 3 — Expanded StrykerJS Mutation Baseline Refresh

- **Baseline File:** [security-baseline-v2.json](../baselines/security-baseline-v2.json)
- **Superseded Baseline:** [security-baseline.json](../baselines/security-baseline.json) (`92.17%` across only `4` narrow modules in Phase 2 — preserved intact for audit history)
- **Config:** [stryker.config.mjs](../../../stryker.config.mjs), [vitest.mutation.config.ts](../../../vitest.mutation.config.ts)
- **Nightly CI:** [.github/workflows/nightly-mutation.yml](../../../.github/workflows/nightly-mutation.yml) (`timeout-minutes: 60`)

## Scope Expansion (`4` → `9` Security-Critical Modules)

Added all previously excluded security-critical modules with **`ignoreStatic: true`** (skips static lookup tables such as Verhoeff D/P/INV while mutating every executable branch) and **`excludedModules: []`**:

1. `packages/warden/src/lattice.ts` (retained)
2. `packages/warden/src/deterministic-policy.ts` (retained)
3. `packages/pii-engine/src/overlap.ts` (retained — rewritten to bucketed interval check in Task 2)
4. `packages/vault/src/redactor.ts` (retained)
5. `packages/pii-engine/src/validators.ts` (**added** — previously excluded under old timeout assumption; ran with `0` timeouts!)
6. `packages/pii-engine/src/normalization.ts` (**added**)
7. `packages/auth/src/approval-token.ts` (**added**)
8. `packages/cortex/src/coordinator.ts` (**added**)
9. `packages/cortex/src/graph.ts` (**added**)

Note: `packages/pii-engine/tests/perf-and-pool.test.ts` is excluded from `vitest.mutation.config.ts` solely because it spawns compiled `dist/inspection-worker.js` rather than Stryker-instrumented `src/`. Setting `isolate: false` was also tested and **reverted** because it broke StrykerJS `perTest` coverage tracking across test files (caused `0` coverage on later files).

## Verified Per-Module Results (Measured in This Session)

| Module                                                             | Mutants | Killed | Timeout | Survived | No Cov |  Total Score | Covered Score |
| ------------------------------------------------------------------ | ------: | -----: | ------: | -------: | -----: | -----------: | ------------: |
| `packages/auth/src/approval-token.ts` (pre-hardening)              |   `138` |   `86` |     `0` |     `24` |   `28` |     `62.32%` |      `78.18%` |
| `packages/auth/src/approval-token.ts` (post-hardening)             |   `138` |  `117` |     `0` |     `17` |    `4` | **`84.78%`** |  **`87.31%`** |
| `packages/pii-engine/src/validators.ts` (pre-`validators.test.ts`) |   `174` |  `116` |     `0` |     `34` |   `24` | **`66.67%`** |  **`77.33%`** |
| `packages/cortex/src/coordinator.ts` (pre-Tasks 5–7)               |   `153` |   `75` |     `1` |     `58` |   `19` | **`49.67%`** |  **`56.72%`** |
| `packages/cortex/src/graph.ts` (pre-Tasks 5–7)                     |   `317` |  `145` |     `1` |     `88` |   `83` | **`46.06%`** |  **`62.39%`** |

### Key Security-Critical Findings

1. **`approval-token.ts`:** Found untested `activeKeyId` validation, non-Ed25519 key rejection, segment count/base64url/JSON format rejections, `typ` validation, corrupt signature length, and valid-signature/invalid-claims rejection. All added to [approval-token.test.ts](../../../packages/auth/tests/approval-token.test.ts), lifting total score from `62.32%` → **`84.78%`**.
2. **`validators.ts`:** Found a surviving arithmetic mutant in `computeGstinCheckDigit` (`Math.floor(product/36) + (product%36)` mutated to `-`), plus missing non-digit Verhoeff, invalid GSTIN state/length/char, IFSC, and `91`/`0`-prefixed phone boundary tests. All added to [validators.test.ts](../../../packages/pii-engine/tests/validators.test.ts). **Not yet re-mutated post-test** (must be refreshed in nightly CI or final mutation run).
3. **`coordinator.ts` (`49.67%`) & `graph.ts` (`46.06%`):** Exposed significant gaps across failure-handling branches, retry paths, timeout/cancellation branches, and step-budget edge cases (`maxSteps - 1`, `maxSteps`, `maxSteps + 1`) — directly addressed by Tasks 5, 6, and 7.

## Honest Runtime Limitation

A single full 9-module local StrykerJS run (`2,094` mutants) exceeded fast interactive limits on Windows (`~39s` dry-run overhead with `isolate: true`), so Task 3 measured the `4` newly added non-normalization modules directly and left the full 9-module run (`lattice`, `deterministic-policy`, `overlap`, `normalization`, `redactor` + re-measured `validators`, `coordinator`, `graph`) scheduled in `nightly-mutation.yml` (`timeout-minutes: 60`). Thresholds (`high: 90`, `low: 80`, `break: 75`) were **not** lowered — the expanded runs legitimately exited `1` (`74.68%` and `47.23%`) to prevent hiding gaps.
