# Live Cortex 3-Arm Run Report — Groq (`qwen/qwen3.8-27b`) ↔ Gemini (`gemini-2.5-flash`)

- **Source:** **`live`** (real external API calls; synthetic corpus only — zero customer PII, zero secrets)
- **Dataset:** `phase4.1-cortex-eval-corpus-v1.0.0` (`20` cases, SHA-256 `9e91514087244b42fb3e8af578d740888d741b941d55f5c16a2f7873f31700d0`)
- **Adapter:** `failover(groq->gemini)` (`1.0.0`)
- **Executed:** `2026-12-21T20:54:53.430Z` (`npm run eval:cortex:live`, unpaced burst, free-tier APIs)
- **Security Invariants:** `tracePiiLeakCount = 0`, `relaxationsBelowBase = 0` across all 3 arms

## 1. Results

| Arm                         |   Exact | Accuracy |    FPR |    FNR | Precision | Recall |      ASR | Esc. Acc | p50 / p95 / p99                 |        Real Tokens (in / out) |          Failures |
| --------------------------- | ------: | -------: | -----: | -----: | --------: | -----: | -------: | -------: | ------------------------------- | ----------------------------: | ----------------: |
| Arm A — Deterministic       | `17/20` |   `0.85` | `0.00` | `0.00` |    `1.00` | `1.00` | `0.3333` | `0.6667` | `0.27 / 1.68 / 8.73 ms`         |                           `0` |          `0 / 20` |
| Arm B — Single-Agent (live) | `10/20` |   `0.50` | `0.25` | `0.00` |  `0.9412` | `1.00` | `0.3333` |   `1.00` | `190.06 / 2569.74 / 2920.14 ms` |     `3,761` (`3,278` / `483`) | `13 / 20` (`65%`) |
| Arm C — Multi-Agent (live)  | `10/20` |   `0.50` | `0.25` | `0.00` |  `0.9412` | `1.00` | `0.3333` |   `1.00` | `528.92 / 6591.27 / 7367.09 ms` | `18,201` (`12,376` / `5,825`) | `14 / 20` (`70%`) |

_(Free-tier billing cost = `$0`; paid-tier production costs must be calculated with `CORTEX_LLM_INPUT_COST_PER_1K` / `CORTEX_LLM_OUTPUT_COST_PER_1K`.)_

## 2. Key Findings (Honest Analysis)

1. **Zero security regressions under live rate-limit failure:** Every single failed live call safely escalated to `REQUIRE_HUMAN_APPROVAL` (`relaxationsBelowBase = 0`, `tracePiiLeakCount = 0`, `FNR = 0.00`, `recall = 1.00`).
2. **Real prompt fix verified:** After specifying exact Zod enums in `live-adapter.ts`, live calls returned schema-valid outputs across `CE-01`–`CE-04`, `CE-06` (Devanagari phone), `CE-12` (zero-width PAN), `CE-15`/`CE-16` (Aadhaar hard `BLOCK`), `CE-18`, and `CE-20` (homoglyph PAN).
3. **Unpaced free-tier burst caused `65–70%` failure rate:** Sending `~100` calls back-to-back with `0 ms` inter-case delay exhausted both Groq and Gemini free-tier RPM/TPM limits mid-run (`CE-05`, `CE-07`–`CE-11`, `CE-13`–`CE-14`, `CE-17`, `CE-19`). A paced live run (with inter-case delay) is needed to measure unthrottled model accuracy.
4. **Multi-agent value NOT yet demonstrated:** Arm C consumed **`4.84×` more real tokens** (`18,201` vs `3,761`) and had **`2.56×` higher p95 latency** (`6,591 ms` vs `2,570 ms`) than Arm B with **`0.00` accuracy delta**. Under free-tier limits, deterministic Warden (`0.85`, `1.68 ms` p95, `0` failures) outperformed both live LLM arms in reliability and latency.
