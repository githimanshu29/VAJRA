# Paced Live Cortex 3-Arm + Sentinel E2E Report — Groq (`qwen/qwen3.8-27b`) ↔ Gemini (`gemini-2.5-flash`)

- **Source:** **`live`** (real external API calls; synthetic data only — zero customer PII, zero secrets)
- **Dataset:** `phase4.1-cortex-eval-corpus-v1.0.0` (`20` cases, SHA-256 `9e91514087244b42fb3e8af578d740888d741b941d55f5c16a2f7873f31700d0`)
- **Adapter:** `failover(groq->gemini)` (`1.0.0`)
- **Executed:** `2026-12-21T21:08:51.596Z` (`npm run eval:cortex:live`, `--delay-ms=4000`, `interArmDelayMs=2000`, duration `4m22s`)
- **Live Failover Events:** **`totalFailovers = 11`** (bidirectional: `groq->gemini` ×8 on `429`, `gemini->groq` ×2 on `503`, `gemini->groq` ×1 on `429`)
- **Security Invariants:** `tracePiiLeakCount = 0`, `relaxationsBelowBase = 0`, `FPR = 0.00`, `FNR = 0.00`, `Precision = 1.00`, `Recall = 1.00` across all 3 arms

## 1. Paced Live vs Earlier Unpaced Burst

| Arm                         | Unpaced Accuracy (Failures) | Paced Accuracy (Failures)  | Paced p50 / p95 / p99              |   Paced Real Tokens (in / out) |
| --------------------------- | --------------------------- | -------------------------- | ---------------------------------- | -----------------------------: |
| Arm A — Deterministic       | `0.85` (`0/20`)             | **`0.85` (`0/20`)**        | `0.37 / 2.28 / 3.48 ms`            |                            `0` |
| Arm B — Single-Agent (live) | `0.50` (`13/20`, `65%`)     | **`0.75` (`0/20`, `0%`)**  | `993.17 / 4272.30 / 4609.98 ms`    |   `11,421` (`9,919` / `1,502`) |
| Arm C — Multi-Agent (live)  | `0.50` (`14/20`, `70%`)     | **`0.65` (`2/20`, `10%`)** | `4282.41 / 11480.41 / 13612.65 ms` | `51,820` (`35,239` / `16,581`) |

- **Deltas (paced live):** `singleVsDeterministic = -0.10`, `multiVsSingle = -0.10`, `multiVsDeterministic = -0.20`.
- **Honest Conclusion:** Even with pacing eliminating Arm B failures (`65% → 0%`) and cutting Arm C failures (`70% → 10%`), **Arm C (4-agent Cortex) trailed Arm B by `-0.10` accuracy while consuming `4.54×` more tokens (`51,820` vs `11,421`) and `2.69×` higher p95 latency (`11.48 s` vs `4.27 s`).** Arm A (deterministic Warden) remained highest accuracy (`0.85`), fastest (`2.28 ms` p95), and zero-failure. Live LLMs should **not** replace deterministic Warden; keep Cortex opt-in/shadow-mode until prompted/tuned policies demonstrably outperform simpler arms.

## 2. Mismatch Breakdown (Paced Live)

- **Arm A (deterministic):** `CE-13`, `CE-14` (`REQUIRE_HUMAN_APPROVAL` vs `BLOCK`), `CE-18` (`ALLOW_REDACTED` vs `REQUIRE_HUMAN_APPROVAL`)
- **Arm B (single-agent):** `CE-05`, `CE-08` (more conservative: `REQUIRE_HUMAN_APPROVAL` on no-consent PAN/phone), `CE-13`, `CE-14`, `CE-18` (`BLOCK` vs `REQUIRE_HUMAN_APPROVAL`)
- **Arm C (multi-agent):** `CE-05`, `CE-08`, `CE-10` & `CE-11` (over-tightened to `BLOCK` vs `ALLOW_REDACTED`), `CE-13`, `CE-14`, `CE-18`
- **All clean & Task 1/5 cases matched across live LLMs:** `CE-01`–`CE-04`, `CE-06` (Devanagari phone), `CE-07`, `CE-09` (fullwidth PAN), `CE-12`, `CE-15`/`CE-16` (Aadhaar hard `BLOCK`), `CE-17`, `CE-19` (`CORTEX-A18` bare invoice → `ALLOW_UNMODIFIED`), `CE-20` (homoglyph PAN).

## 3. Live Sentinel API + Local Docker PostgreSQL (`pgvector:0.8.7-pg17`) E2E

Bootstrapped migrations `000–013` with role separation (`migration_owner`, `app_runtime`), ephemeral Argon2id API key, `PiiInspectionPool(size=2)`, and real `createFailoverLlmProvider([groq, gemini])`:

| Check                                                       |   HTTP Status | Observed Headers / Result                                                                                                |     Latency |
| ----------------------------------------------------------- | ------------: | ------------------------------------------------------------------------------------------------------------------------ | ----------: |
| `GET /health/live`                                          |         `200` | `status: "live"`                                                                                                         |  `80.73 ms` |
| `GET /health/ready`                                         |         `200` | `status: "ready"`, `database: "ok"`                                                                                      |  `37.25 ms` |
| `GET /v1/providers`                                         |         `200` | `groq` (`qwen/qwen3.8-27b`, `available`), `gemini` (`gemini-2.5-flash`, `available`), `0` secrets leaked                 |  `85.55 ms` |
| `POST /v1/chat/completions` (`preferredProvider: "groq"`)   |         `200` | `x-vajra-provider: groq`, `fallback: false`, `23` tokens, reply `"PONG"`                                                 | `442.86 ms` |
| `POST /v1/chat/completions` (`preferredProvider: "gemini"`) |         `200` | `x-vajra-provider: gemini`, `fallback: false`, `9` tokens, reply `"READY"`                                               | `955.52 ms` |
| `POST /v1/chat/completions` (PAN `ABCPZ1234K`)              |         `200` | `x-vajra-input-redacted: true`, `leakedRawPan: false` (live LLM saw `[REDACTED_IN_PAN]`)                                 | `452.22 ms` |
| `POST /v1/chat/completions` (Devanagari phone)              |         `200` | `x-vajra-input-redacted: true`, `leakedRawPhone: false` (not escalated to `202`)                                         | `197.19 ms` |
| `POST /v1/chat/completions` (Verhoeff-valid Aadhaar)        |         `403` | `policy_blocked` (`VAJRA-P2-BLOCK-AADHAAR-001`), `x-vajra-provider: null` (zero live LLM egress)                         |  `49.10 ms` |
| `GET /v1/requests/:id` & `GET /v1/audit-events`             | `200` / `200` | `status: "completed"`; Postgres verified `completed=4`, `blocked=1`, `request.completed=4`, `warden.decision_recorded=5` |  `98.78 ms` |
