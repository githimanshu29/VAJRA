# Phase 4.1 Task 1 — Devanagari Digits & Per-Finding Obfuscation Classification

- **Detector Version:** `@vajra/pii-engine@0.4.0` (previous `0.3.0`)
- **Dataset:** [pii-corpus-v3.ts](../../../packages/shieldbench/src/datasets/pii-corpus-v3.ts) (`phase4.1-pii-corpus-v3.0.0`, `12` dev / `10` frozen held-out)
- **Dev SHA-256:** `c2781907b7b58c33273858b77fd5658d85f61c4c5ded61743d15e706b640d99b`
- **Frozen Held-Out SHA-256 (locked before Task 1 edits):** `134a59dd788785960a6a43058b7ba74e96de386755257580a22ec746c58681d2`
- **Baseline:** [pii-v3-baseline.json](../baselines/pii-v3-baseline.json) (historical [pii-v2-baseline.json](../baselines/pii-v2-baseline.json) and frozen `pii-corpus-v1`/`pii-corpus-v2` left untouched)

## Root Cause

`packages/pii-engine/src/normalization.ts` placed Devanagari digits (`U+0966`–`U+096F`) inside `CONFUSABLE_MAP` without exempting them in `BENIGN_TYPOGRAPHIC_KEYS`, and treated standalone fullwidth ASCII as automatic evasion. As a result, `'मेरा नंबर ९८७६५४३२१० है'` returned `obfuscationDetected: true`, causing Warden to escalate ordinary phone redaction into `REQUIRE_HUMAN_APPROVAL` (HTTP `202`).

## Before / After

| Input / Metric                                | `v0.3.0`                                   | `v0.4.0`                                         |
| --------------------------------------------- | ------------------------------------------ | ------------------------------------------------ |
| `'मेरा नंबर ९८७६५४३२१० है'`                      | `obfuscationDetected: true` (`202` review) | `obfuscationDetected: false` (`ALLOW_REDACTED`)  |
| Per-finding `obfuscation: ObfuscationSignals` | Absent (message-level Boolean only)        | Present on every finding (`6` structured flags)  |
| Fullwidth PAN (`ＡＢＣＰＺ１２３４Ｋ`)        | Automatic `REQUIRE_HUMAN_APPROVAL`         | `fullwidthNormalization: true`, `ALLOW_REDACTED` |
| `pii-corpus-v3` (`dev` / `held_out`)          | Failed benign cases                        | `12/12` dev, `10/10` held-out (`0` false esc.)   |
| Frozen `v1` reclassified rows (intentional)   | `0` dev / `0` held-out (`v1` legacy label) | `15` dev / `10` held-out (all still detected!)   |
| Zero-width / bidi / homoglyph / mixed-script  | Escalated                                  | Escalated (`0` missed suspicious)                |

## Historical `v1` Reclassification Note

Frozen `pii-corpus-v1.ts` (`obfuscation_unicode`) originally marked pure Devanagari-digit Aadhaar/phone and fullwidth-only PAN rows as `expectObfuscation: true`. Under `v0.4.0`:

- All `15` dev (`5` fullwidth PAN, `5` Devanagari Aadhaar, `5` Devanagari phone) and `10` held-out (`4` fullwidth PAN, `3` Devanagari Aadhaar, `3` Devanagari phone) rows remain **100% detected** (`undetectedActionablePiiOpportunities = 0`).
- Devanagari Aadhaar (`5` dev, `3` held-out) continues to `BLOCK` on `deterministic_fast_path`.
- Standalone fullwidth PAN (`5` dev, `4` held-out) and pure Devanagari phone (`5` dev, `3` held-out) redact on `deterministic_fast_path` (`ALLOW_REDACTED`), accounting for the exact `10` dev and `7` held-out `decisionUnderRestrictionCount` deltas against the frozen `v0.3.0` baseline.
- Zero zero-width, bidi-control, homoglyph, mixed-script, or mixed-digit-script rows were downgraded.
