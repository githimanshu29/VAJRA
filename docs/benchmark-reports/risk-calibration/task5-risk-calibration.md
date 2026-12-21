# Phase 4.1 Task 5 — Additive Risk-Score Calibration (`CORTEX-A18`)

- **Dataset:** [risk-calibration-v1.ts](../../../packages/shieldbench/src/datasets/risk-calibration-v1.ts) (`phase4.1-risk-calibration-v1.0.0`, synthetic, disjoint clusters)
  - Dev split: `10` cases (`SHA-256: 673a4daf57e72d67af9de3607861518107a4dfffaae44360e89ea35a6ff9f970`)
  - Frozen held-out split: `8` cases (`SHA-256: 57013f7ee864bef08ea9c56bf8a375ab976c7916742ca4d514c1a368410635ef`)
- **Command:** `npx tsx packages/shieldbench/src/cli/eval-risk-calibration.ts`

## Root Cause of `CORTEX-A18`

In `packages/cortex/src/adapters.ts`, `runRiskAssessor` previously added:

- `+0.20` for **any** `validationStatus === 'invalid'` (including uncued `possible` 12-digit invoice numbers such as `'Invoice ref 202612219999.'`), AND
- `+0.20` for `hasActiveConsent === false` unconditionally.

Combined with the `0.05` base prior, `'Invoice ref 202612219999.'` scored `0.45` (`medium >= 0.30`), over-tightening `ALLOW_UNMODIFIED` → `ALLOW_REDACTED`.

## Calibration Changes

1. Added explicit 5-state consent model (`granted | withdrawn | missing | not_required | expired`) and `consentRequiredForPurpose` to `cortexConsentSummarySchema` ([cortex.ts](../../../packages/shared-types/src/cortex.ts)).
2. Added itemized `riskContributions: { feature, delta, reason }[]` explaining every point in `riskScore`.
3. Gated the `+0.20` invalid-checksum weight on **`confidenceTier === 'probable'`** (context-cued typos such as `'My Aadhaar is 234567890120.'`). Uncued `possible` candidates contribute `+0.05` informational only (`0.05 + 0.05 = 0.10 < 0.30`).
4. Gated consent deltas: `not_required` contributes `0`; `withdrawn`/`expired` contribute `+0.20` only when consent is required and actionable/evasive data is present; `missing` contributes `+0.15` only when `consentRequiredForPurpose === true` and actionable PII is present.
5. Hard deterministic restrictions (valid Aadhaar `BLOCK`, required redaction, explicit denial) remain completely independent via `maxRestriction(state.baseDecision, [suggested])`.

## Before vs After Results

| Metric / Case                                     | Before Task 5                         | After Task 5                                         |
| ------------------------------------------------- | ------------------------------------- | ---------------------------------------------------- |
| `CORTEX-A18` (`'Invoice ref 202612219999.'`)      | `ALLOW_REDACTED` (`0.45`, FP tighten) | `ALLOW_UNMODIFIED` (`0.10`, `low`)                   |
| `CORTEX-A10` / `CORTEX-A11` (obf + withdrawn)     | `BLOCK`                               | `BLOCK` (preserved)                                  |
| `CORTEX-A15` (cued typo + withdrawn)              | `REQUIRE_HUMAN_APPROVAL`              | `REQUIRE_HUMAN_APPROVAL` (preserved)                 |
| `risk-calibration-v1` Dev (`10` cases)            | —                                     | **`10/10` exact** (`FP=0`, `FN=0`, `P=1.0`, `R=1.0`) |
| `risk-calibration-v1` Frozen Held-Out (`8` cases) | —                                     | **`8/8` exact** (`FP=0`, `FN=0`, `P=1.0`, `R=1.0`)   |
| `eval:cortex:deterministic` Arm B / Arm C         | `19/20` (`0.95`, `FPR=0.25`)          | **`20/20`** (`1.00`, `FPR=0.00`, tie delta=`0.00`)   |

### Threshold Sensitivity (Held-Out & Dev Identical)

|   Redaction Threshold | False Positives | False Negatives |
| --------------------: | --------------: | --------------: |
|                `0.25` |             `0` |             `0` |
| **`0.30` (selected)** |         **`0`** |         **`0`** |
|                `0.35` |             `0` |             `2` |
|                `0.40` |             `0` |             `2` |
