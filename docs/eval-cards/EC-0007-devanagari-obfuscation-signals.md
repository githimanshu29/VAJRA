# EC-0007: Devanagari Digits & Per-Finding Obfuscation Signals

- **Status:** Accepted (Phase 4.1 Task 1)
- **Detector Version:** `@vajra/pii-engine@0.4.0`
- **Dataset:** `phase4.1-pii-corpus-v3.0.0` (`packages/shieldbench/src/datasets/pii-corpus-v3.ts`, synthetic)
  - Dev split: `12` cases (`SHA-256: c2781907b7b58c33273858b77fd5658d85f61c4c5ded61743d15e706b640d99b`)
  - Frozen held-out split: `10` cases (`SHA-256: 134a59dd788785960a6a43058b7ba74e96de386755257580a22ec746c58681d2`)
- **Baseline:** `docs/benchmark-reports/baselines/pii-v3-baseline.json`
- **Report:** `docs/benchmark-reports/pii/task1-devanagari-and-obfuscation.md`

## Invariants

1. Pure Devanagari digits (e.g. `'मेरा नंबर ९८७६५४३२१० है'`), ordinary ASCII digits, ellipses, trademarks, compatibility ligatures, dashes, and NBSP do **not** set `obfuscationDetected: true` and do **not** escalate to `REQUIRE_HUMAN_APPROVAL`.
2. Standalone fullwidth ASCII sets `obfuscation.fullwidthNormalization = true` only (informational signal, not automatic human approval).
3. Suspicious signals — `zeroWidthCharacter`, `bidiControl`, `mixedScript`, `mixedDigitScripts`, `homoglyphDetected` — are reported per finding and continue to escalate (`obfuscationDetected: true`).
4. Original UTF-16 spans remain exact and unmodified text is never destructively normalized.

## Limitations

- Format/checksum validation does not prove real-world identity issuance.
- Historical frozen `pii-corpus-v1.ts` carries `15` dev / `10` held-out legacy labels expecting escalation on pure Devanagari digits and standalone fullwidth ASCII; `pii-v2-baseline.json` is preserved unmutated as historical audit evidence.
