# Eval Card `EC-0005`: Phase 3.1 Hardening (`pii-corpus-v2`)

- **Eval Card ID:** `EC-0005`
- **Status:** `Verified` _(local run on `2026-12-21` with `PII_ENGINE_VERSION = 0.3.0`)_
- **Phase / Release:** `Phase 3.1 (Tasks 1–5)`
- **Split Designation:** Both `Development` (`N = 67`) and **Pre-Fix Frozen `Held-Out`** (`N = 54`) with `0` cluster overlap
- **Owner:** VAJRA Core Engineering

## Behavior / Requirement Tested

Validates all five Phase 3.1 detection & egress hardening improvements on a **new** dataset version (`phase3.1-pii-corpus-v2.0.0`) without mutating frozen `pii-corpus-v1`:

1. Benign typographic Unicode (`café`, `ﬁ`, em/en-dash, NBSP, emoji ZWJ, Indic digits outside IDs) does **not** falsely escalate PII.
2. Genuine evasion (zero-width, bidi overrides, Cyrillic homoglyphs) still sets `obfuscationDetected: true`.
3. `confirmed` / `probable` / `possible` confidence tiers behave accurately (format validity ≠ identity verification).
4. Bounded spaced/hyphenated `IN_PAN`, `IN_GSTIN`, and `IN_IFSC` are detected while avoiding prose hard negatives (`order 1234 at desk 5`, `alpha 2026 x-ray`, `ABCDE 9999`, `12345 67890`).
5. Cross-message adjacent same-role split identifiers (`ABCPE` | `1234F`, mid-token, Aadhaar, phone) are projected back to exact partial `(messageIndex, [start, end))` spans, and role boundaries (`user`+`assistant`, `system`+`user`) are **never** joined.

## Freeze Manifest

- **Dataset:** `packages/shieldbench/src/datasets/pii-corpus-v2.ts`
- **Dev SHA-256:** `10b08ff6f7c85662b96891d9f8faaf7fe3aadfbcb80fd4d848e12f6062781bc4`
- **Held-Out SHA-256 (frozen BEFORE Task 5 detector edits):** `66f1dd6a8e12b048a706fe888dd0a80ad14d8d2e8690f3a44d372beec76bd53a` (locked in `pii-v2-benchmark.test.ts`)

## Before / After Results (`0.2.0` → `0.3.0`)

| Split      | Version | Exact Match | False Escalations | Missed Obfuscations | Under-Restricted |
| ---------- | ------- | ----------- | ----------------- | ------------------- | ---------------- |
| `dev`      | `0.2.0` | `35 / 67`   | `0`               | `0`                 | `32`             |
| `dev`      | `0.3.0` | `67 / 67`   | `0`               | `0`                 | `0`              |
| `held_out` | `0.2.0` | `30 / 54`   | `0`               | `0`                 | `20`             |
| `held_out` | `0.3.0` | `53 / 54`   | `0`               | `0`                 | `0`              |

### Slice Breakdown (`0.3.0`)

- `benign_unicode`: `12/12` dev, `8/8` held-out (`0` false escalations)
- `genuine_evasion`: `6/6` dev, `6/6` held-out (`0` missed obfuscations)
- `spaced_identifiers`: `0/20 → 20/20` dev, `0/15 → 15/15` held-out
- `spaced_hard_negative`: `6/6` dev, `5/6` held-out (`PII-V2-SHNG-H04` noted below)
- `confidence_tiers`: `9/9` dev, `9/9` held-out
- `cross_message_same_role`: `0/12 → 12/12` dev, `0/8 → 8/8` held-out
- `cross_message_role_boundary`: `2/2` dev, `2/2` held-out

## Known Limitations & Honest Disclosure

- **Frozen synthetic label flaw (`PII-V2-SHNG-H04`):** `'Node pool 98765 43210 scaled.'` was mistakenly placed in `spaced_hard_negative` with `expectedFindings: []`, even though `98765 43210` matches a valid 10-digit Indian mobile number (`IN_PHONE:valid:confirmed`). Rather than mutating the frozen held-out split, this is recorded honestly and will be corrected only in a future `pii-corpus-v3` dataset.
- **Bounded cross-message window:** Adjacent same-role inspection caps each side to `64` UTF-16 code units (surrogate-pair safe) and handles pairs of adjacent messages (not arbitrary 3+ message fragments spanning >64 chars each).
- **Same author/generator:** Synthetic cases in `v2` share the same engineering author; independent human-reviewed external/production-like cases remain needed before claiming real-world recall.
- **Free-text PII:** Person names and street addresses (English or Hinglish) remain outside v0.3.0 structured detectors.
- **Re-inspection ceiling:** Task 4 egress re-scan cannot catch identifiers missed by `@vajra/pii-engine` on both passes.
