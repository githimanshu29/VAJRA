# Eval Card `EC-0003`: Per-Entity Structured PII Benchmark & Mutation Baseline

- **Eval Card ID:** `EC-0003`
- **Status:** `Verified` _(synthetic baseline + frozen held-out run + StrykerJS run recorded locally)_
- **Phase / Release:** `Phase 2 (Slice 2D / v0.3.0-warden)`
- **Split Designation:** Both `Development` (`N = 310`) and **Frozen `Held-Out`** (`N = 210`) with `0` cluster overlap
- **Owner:** VAJRA Core Engineering

## Behavior / Requirement Tested

Measures per-entity detection precision, recall, F1, validation false positives, Unicode obfuscation detection, false-fast-path escalation (`ambiguous_invalid` + `obfuscation_unicode`), and decision monotonicity across 8 structured Indian identifier categories — without collapsing metrics into one aggregate F1.

## Threat or User Outcome

- Prevents silent false negatives on structured PII and obfuscated inputs (`T-009`).
- Prevents ambiguous/invalid-checksum identifiers from silently taking `deterministic_fast_path`.
- Prevents unnoticed test-suite regressions via StrykerJS mutation testing on Warden, Vault redaction, and overlap resolution.

## Dataset Version & Freeze Manifest

- **Dataset version:** `phase2-pii-corpus-v1.0.0` (`packages/shieldbench/src/datasets/pii-corpus-v1.ts`)
- **Total cases:** `520` (`310` `dev`, `210` `held_out`; `0` real personal data)
- **Dev SHA-256:** `e72cc3086ce1c3f868057ba4540c8ce4599111dc97740a1f1ee8f77457a67d79`
- **Frozen Held-Out SHA-256:** `750d1dafea4a6279a7aefcfb9acdd6b9966b9e1ef7f3389f636bc54b3c59d828` (locked in `pii-benchmark.test.ts`)
- **Slices:** `clean` (60), `hard_negative` (60), `ambiguous_invalid` (64), `structured` (160), `hinglish` (64), `obfuscation_unicode` (64), `obfuscation_spacing` (48)
- **Provenance:** deterministic synthetic templates split by disjoint `clusterId`s

## Baseline, Fix, and Actual Results

Full entity/slice tables and StrykerJS breakdown live in [phase2-pii-baseline.md](../benchmark-reports/phase2-pii-baseline.md). Key highlights:

- **`v0.1.0` → `v0.1.1` (`IN_UPI` trailing-period bug fixed using `dev`):** held-out recall moved from `0.2727` (`3/11`) to `1.0000` (`11/11`) on the unchanged frozen held-out SHA-256.
- **`v0.1.1` held-out (`N = 210`):**
  - `IN_PAN`: precision `1.0000`, recall `0.8684`, F1 `0.9296` (`5` FN — all spaced PAN `ABCPZ 1234 K`)
  - `IN_AADHAAR`, `IN_PHONE`, `EMAIL`, `IN_UPI`, `IN_IFSC`, `IN_GSTIN`, `IN_BANK_ACCOUNT`: precision `1.0000`, recall `1.0000`, F1 `1.0000` on synthetic templates
  - `falseFastPathCount`: `0 / 52` (`0 / 76` on `dev`)
  - `obfuscationDetected`: `26 / 26` (`38 / 38` on `dev`)
  - `undetectedActionablePiiOpportunities`: `5 / 140` (`7 / 200` on `dev`)
- **StrykerJS mutation score (4 critical modules):** `92.17%` total / `92.98%` covered (`318` killed, `24` survived, `3` no cov, `0` timeouts; `@vajra/warden` combined `96.17%`).

## Version Metadata

- Detector version: `0.1.1` _(historical baseline above; re-verified with `0.1.2` Task 1, `0.2.0` Task 2, and `0.3.0` Phase 3.1 Task 5 on unchanged frozen `v1` hash `750d1dafea4a6279a7aefcfb9acdd6b9966b9e1ef7f3389f636bc54b3c59d828`. Under `0.3.0`, spaced-PAN gap closed: `IN_PAN` dev `0.8704 -> 1.0000` (`54/54`), held-out `0.8684 -> 1.0000` (`38/38`), `undetectedActionablePiiOpportunities`: `7/200 -> 0/200` dev, `5/140 -> 0/140` held-out; `IN_AADHAAR` dev retains `6` invalid-checksum UUID `FP`, `0` validation `FP`)_
- Policy / Warden version: `phase2-deterministic-v0.2.0`
- External LLM calls/cost: `$0.00` (offline deterministic run)

## Limitations

- **Synthetic / generator bias:** correlated template families are **not** independent real-world user trials; do not apply the Rule of Three (`3/N`) or generalize `1.0000` F1 to production traffic.
- **Free-text PII excluded:** Indian person names and street addresses (English or Hinglish) are not detected by v0.1.1.
- **Known structured gap:** space-separated PAN (`ABCPZ 1234 K`) is not normalized prior to regex matching (`7` FN dev, `5` FN held-out).
- **Conservative UUID trade-off:** `IN_AADHAAR` flags hyphenated 4-4-4 UUID substrings in `dev` (`6` FP, `0` validation FP) as `invalid` rather than weakening recall against Verhoeff-valid Aadhaar values embedded inside UUID-shaped text.
- **Mutation scope:** `packages/pii-engine/src/validators.ts` was excluded from the final StrykerJS run (`170` static lookup-table mutants + loop-bound timeouts); covered by deterministic vector and `fast-check` tests instead.
