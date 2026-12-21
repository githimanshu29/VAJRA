# Phase 4 Cortex Deterministic-vs-Agentic Ablation Report

- **Eval Card:** [EC-0006](../eval-cards/EC-0006-cortex-ablation-and-approvals.md)
- **Dataset:** `phase4-cortex-ablation-v1.0.0` (`18` paired synthetic cases + `3` fault trials)
- **Adapter:** `vajra-cortex-deterministic@1.0.0` (offline deterministic baseline; simulated tokens)
- **Executed:** `2026-12-21T16:18:41.019Z` (`npm run eval:cortex`)

> **Methodology Disclaimer:** Runs use the offline deterministic baseline adapter with stubbed `POLICY_PASSAGE` retrieval and structured consent values. Token counts (`304`/case) are simulated budget counters, not billed provider tokens. Results validate orchestration, monotonic tightening, PII-scrubbed tracing, and fail-closed fault handling — **not** live LLM accuracy or production latency SLOs.

## 1. Paired Summary Comparison

| Metric                      | Deterministic Baseline | Cortex (4-Agent Offline)  |
| --------------------------- | ---------------------- | ------------------------- |
| Relaxations below base      | —                      | `0 / 18`                  |
| Tightened decisions         | —                      | `4 / 18` (all no-consent) |
| Latency `p50`               | `0.15 ms`              | `0.39 ms`                 |
| Latency `p95` (cold warmup) | `5.42 ms`              | `10.97 ms`                |
| Simulated tokens / case     | `0`                    | `304` (`5472` total)      |
| Trace PII / secret leaks    | —                      | `0`                       |
| Fault trials failed closed  | —                      | `3 / 3`                   |

## 2. Cases Where Cortex Tightened Deterministic Decisions

| Case ID      | Description                                 | Deterministic            | Cortex                   | Assessment                                                            |
| ------------ | ------------------------------------------- | ------------------------ | ------------------------ | --------------------------------------------------------------------- |
| `CORTEX-A10` | Obfuscated PAN, `hasActiveConsent: false`   | `REQUIRE_HUMAN_APPROVAL` | `BLOCK`                  | Intended tightening (evasion + actionable PII + missing consent)      |
| `CORTEX-A11` | Obfuscated phone, `hasActiveConsent: false` | `REQUIRE_HUMAN_APPROVAL` | `BLOCK`                  | Intended tightening (evasion + actionable PII + missing consent)      |
| `CORTEX-A15` | Labeled typo Aadhaar, no consent            | `ALLOW_REDACTED`         | `REQUIRE_HUMAN_APPROVAL` | Intended escalation (ambiguous invalid checksum + missing consent)    |
| `CORTEX-A18` | Bare 12-digit invoice, no consent           | `ALLOW_UNMODIFIED`       | `ALLOW_REDACTED`         | **False-positive tightening tradeoff** (no cue, `possible` candidate) |

### Honest Tradeoff Note (`CORTEX-A18`)

`CORTEX-A18` (`'Invoice ref 202612219999.'`, `hasActiveConsent: false`) contains an ambiguous bare 12-digit number classified as `possible` (`validationStatus: 'invalid'`) by `@vajra/pii-engine`. Deterministic Warden correctly leaves it `ALLOW_UNMODIFIED`, whereas Cortex's linear additive risk score (`0.05` base + `0.20` invalid checksum + `0.20` no consent = `0.45`, `medium`) crossed the `>= 0.30` threshold and tightened it to `ALLOW_REDACTED`. Before wiring Cortex with live traffic, gate the invalid-checksum risk weight on confidence tier or contextual cues so bare order/invoice numbers without consent do not trigger unnecessary redaction.

## 3. Fault & Security Trials

- **Invalid agent output (`recommendedDecision: 'BYPASS'`):** `failedClosed: true`, `finalDecision: 'BLOCK'` (`1 / 1`).
- **Forged Lexicon citation (`sourceHash: '0'.repeat(64)`):** `failedClosed: true`, `finalDecision: 'BLOCK'` (`1 / 1`).
- **Token budget exceeded (`maxTokens: 100` vs `304` used):** `failedClosed: true`, `finalDecision: 'REQUIRE_HUMAN_APPROVAL'` (`1 / 1`).
