# Phase 2 PII Baseline & Mutation Benchmark Report

- **Dataset:** `phase2-pii-corpus-v1.0.0` (`520` curated synthetic cases: `310` `dev`, `210` frozen `held_out`, `0` overlapping clusters)
- **Dev SHA-256:** `e72cc3086ce1c3f868057ba4540c8ce4599111dc97740a1f1ee8f77457a67d79`
- **Frozen Held-Out SHA-256:** `750d1dafea4a6279a7aefcfb9acdd6b9966b9e1ef7f3389f636bc54b3c59d828`
- **Policy Version:** `phase2-deterministic-v0.2.0`
- **Executed:** `2026-12-21` (`npm run eval:pii` and `npm run test:mutation`)

> **Methodology & Bias Disclaimer:** This corpus is deterministically generated from disjoint template clusters using synthetic identifiers (zero real personal data). Cases are correlated and **not** independent real-world trials. Do **not** apply the Rule of Three (`3/N`) to claim a real-world leakage rate, and do **not** treat `1.0000` synthetic F1 on structured formats as real-world DPDP recall.

## 1. Before / After on Frozen Held-Out Split (`IN_UPI` Fix)

Running baseline `v0.1.0` uncovered a real regex bug on `dev`: `IN_UPI`'s negative lookahead `(?![A-Za-z0-9.-])` rejected sentence-final UPI IDs followed by a period (e.g. `synthpay1@okaxis.`). Updating the lookahead in `v0.1.1` to `(?![A-Za-z0-9-])(?!\.[A-Za-z0-9])` restored sentence-final detection while continuing to reject domain extensions (`.com`, `.co.in`).

| Detector Version | Split      | TP  | FP  | FN  | Precision | Recall   | F1       |
| ---------------- | ---------- | --- | --- | --- | --------- | -------- | -------- |
| `0.1.0`          | `dev`      | 5   | 0   | 12  | `1.0000`  | `0.2941` | `0.4545` |
| `0.1.1`          | `dev`      | 17  | 0   | 0   | `1.0000`  | `1.0000` | `1.0000` |
| `0.1.0`          | `held_out` | 3   | 0   | 8   | `1.0000`  | `0.2727` | `0.4285` |
| `0.1.1`          | `held_out` | 11  | 0   | 0   | `1.0000`  | `1.0000` | `1.0000` |

## 2. Per-Entity Metrics (`detectorVersion: 0.1.1`)

### Development Split (`N = 310`)

| Entity Type       | TP  | FP  | FN  | Validation FP | Precision | Recall   | F1       | Sample Failures                                            |
| ----------------- | --- | --- | --- | ------------- | --------- | -------- | -------- | ---------------------------------------------------------- |
| `IN_PAN`          | 47  | 0   | 7   | 0             | `1.0000`  | `0.8704` | `0.9307` | `PII-V1-SPC-D04`, `D08`, `D12` (spaced PAN gap)            |
| `IN_AADHAAR`      | 59  | 6   | 0   | 0             | `0.9077`  | `1.0000` | `0.9516` | `PII-V1-HNEG-D06`, `D12`, `D18` (UUID 4-4-4 invalid match) |
| `IN_PHONE`        | 33  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                                          |
| `EMAIL`           | 17  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                                          |
| `IN_UPI`          | 17  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                                          |
| `IN_IFSC`         | 17  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                                          |
| `IN_GSTIN`        | 25  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                                          |
| `IN_BANK_ACCOUNT` | 16  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                                          |

### Frozen Held-Out Split (`N = 210`)

| Entity Type       | TP  | FP  | FN  | Validation FP | Precision | Recall   | F1       | Sample Failures                                 |
| ----------------- | --- | --- | --- | ------------- | --------- | -------- | -------- | ----------------------------------------------- |
| `IN_PAN`          | 33  | 0   | 5   | 0             | `1.0000`  | `0.8684` | `0.9296` | `PII-V1-SPC-H04`, `H08`, `H12` (spaced PAN gap) |
| `IN_AADHAAR`      | 41  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |
| `IN_PHONE`        | 22  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |
| `EMAIL`           | 15  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |
| `IN_UPI`          | 11  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |
| `IN_IFSC`         | 11  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |
| `IN_GSTIN`        | 17  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |
| `IN_BANK_ACCOUNT` | 11  | 0   | 0   | 0             | `1.0000`  | `1.0000` | `1.0000` | —                                               |

## 3. Slice & Security Invariant Summary (`v0.1.1`)

| Slice                 | Dev Exact | Dev Obfuscation | Held-Out Exact | Held-Out Obfuscation |
| --------------------- | --------- | --------------- | -------------- | -------------------- |
| `clean`               | `36 / 36` | —               | `24 / 24`      | —                    |
| `hard_negative`       | `30 / 36` | —               | `24 / 24`      | —                    |
| `ambiguous_invalid`   | `38 / 38` | —               | `26 / 26`      | —                    |
| `structured`          | `96 / 96` | —               | `64 / 64`      | —                    |
| `hinglish`            | `38 / 38` | —               | `26 / 26`      | —                    |
| `obfuscation_unicode` | `38 / 38` | `38 / 38`       | `26 / 26`      | `26 / 26`            |
| `obfuscation_spacing` | `21 / 28` | —               | `15 / 20`      | —                    |

- **False-fast-path count** (obfuscated or ambiguous-invalid routed to `deterministic_fast_path`): `0 / 76` (`dev`), `0 / 52` (`held_out`).
- **Undetected actionable PII opportunities**: `7 / 200` (`dev`), `5 / 140` (`held_out`) — 100% attributable to the intentionally tracked space-separated PAN gap (`ABCPZ 1234 K`).
- **Decision under-restriction count**: `7` (`dev`), `5` (`held_out`) — the exact same spaced-PAN cases.

## 4. StrykerJS Mutation Testing Summary (`ignoreStatic: true`)

Executed across 4 critical enforcement/redaction/overlap modules (`352` instrumented mutants, `345` non-static evaluated, `0` timeouts, `0` errors, duration `2m 46s`).

| Module                                        | Total %  | Covered % | Killed | Survived | No Cov | Timeout |
| --------------------------------------------- | -------- | --------- | ------ | -------- | ------ | ------- |
| **All 4 modules**                             | `92.17%` | `92.98%`  | 318    | 24       | 3      | 0       |
| `packages/warden/src/deterministic-policy.ts` | `97.95%` | `97.95%`  | 143    | 3        | 0      | 0       |
| `packages/warden/src/lattice.ts`              | `89.19%` | `91.67%`  | 33     | 3        | 1      | 0       |
| `packages/vault/src/redactor.ts`              | `88.42%` | `89.36%`  | 84     | 10       | 1      | 0       |
| `packages/pii-engine/src/overlap.ts`          | `86.57%` | `87.88%`  | 58     | 8        | 1      | 0       |

- **`packages/warden/` combined:** `96.17%` total (`96.70%` covered).
- **Notable equivalent/defensive survivors:** `lattice.ts` (`resolved ?? 'BLOCK'` unreachable fallback; `rank > currentRank` vs `>=` equivalent), `overlap.ts` (`a.end - b.end` unreachable since accepted spans never share `start` and remain non-overlapping).
- **Excluded module disclosure:** `packages/pii-engine/src/validators.ts` was excluded from the final Stryker run because its `170` static Verhoeff lookup-table mutants accounted for ~92% of runtime and loop-bound mutations caused repeated timeouts in the initial combined run. Deterministic vectors and `fast-check` single-digit mutation tests cover Verhoeff, PAN, GSTIN, IFSC, and phone validation directly.
