# VAJRA Observability, SLO Targets & LangSmith vs OpenTelemetry Comparison

## 1. Layer Separation (Spec §11.1)

| Layer                            | Tool                                                                                         | Purpose                                                                                                       | Strict Prohibition                                                                |
| -------------------------------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| **AI Execution**                 | **LangSmith** (`createLangSmithCompatibleTracer` in `@vajra/cortex`)                         | Prompt versions, graph node transitions, retrieved citation IDs, tool calls, and 3-arm comparisons            | Never export raw prompts, raw PII, API keys, approval tokens, or Vault mappings   |
| **Distributed Traces & Metrics** | **OpenTelemetry** (`@opentelemetry/api` + W3C `traceparent` + OTLP/HTTP + `GET /v1/metrics`) | API → DB → Cortex → provider latency correlation, failure counts, block/review/redaction ratios, token totals | Never attach `req.body`, `res.body`, `authorization`, `approvalToken`, or raw PII |
| **Structured Logs & Errors**     | **Pino** (`DEFAULT_LOG_REDACT_PATHS`) + **Sentry** (`createScrubbedSentryReporter`)          | Request outcome logs and exception capture with correlation IDs                                               | Never log secrets, DSNs, PEM keys, `nonce`, `keyHash`, or raw payloads            |
| **Tamper-Evident Evidence**      | **Ledger** (`@vajra/ledger`, `015_phase6_ledger_and_anchors.sql`)                            | Hash-chained audit history with externally signed Merkle roots                                                | **Tamper-evident**, not tamper-proof; no raw prompts or PII                       |

## 2. Preliminary Measured Baseline vs Target SLOs

_(Derived from local/synthetic benchmarks — NOT production load measurements. Formal SLO commitments require Phase 7 k6 load/soak testing.)_

| Metric                                                | Observed Local Baseline                                    | Initial Prototype Target                                            | Degraded Mode / Fail-Closed Action                                                           |
| ----------------------------------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Fast-path inspection (70 KB dense PII, worker pool)   | `15.19 ms` p95                                             | `< 50 ms` p95                                                       | Queue full / timeout → `503 inspection_unavailable`                                          |
| Deterministic Warden (`Arm A`, 20-case corpus)        | `2.28 ms` p95                                              | `< 10 ms` p95                                                       | Exception / invalid schema → `503 policy_engine_unavailable`                                 |
| Live single-agent Cortex (`Arm B`, paced Groq/Gemini) | `4272.30 ms` p95 (`11,421` tokens)                         | Shadow/opt-in only                                                  | Recoverable error → bounded retry → `202 REQUIRE_HUMAN_APPROVAL`                             |
| Live multi-agent Cortex (`Arm C`, paced Groq/Gemini)  | `11480.41 ms` p95 (`51,820` tokens)                        | Shadow/opt-in only                                                  | `security_boundary` / forged citation → immediate `BLOCK`                                    |
| Ledger integrity check (`GET /v1/ledger/verify`)      | `< 20 ms` (local small chain)                              | `intact: true` on 100% scheduled checks                             | `intact: false` → trigger [ledger-tamper-response.md](../runbooks/ledger-tamper-response.md) |
| Provider outage / `429`                               | Bidirectional cooldown failover (`11` events in live eval) | Failover only within `provider_policies.allowed_fallback_providers` | Exhausted → `503 provider_unavailable`                                                       |

## 3. LangSmith Comparison Snapshot

Recorded in [task4-live-paced-groq-gemini-run-2026-12-22.md](../benchmark-reports/cortex/task4-live-paced-groq-gemini-run-2026-12-22.md) (`N = 20` synthetic dev cases, preliminary):

- **Deterministic Warden (`Arm A`):** `85%` accuracy, `0%` failures, `0` tokens, `2.28 ms` p95
- **Single-Agent (`Arm B`):** `75%` accuracy, `0%` failures, `11,421` tokens, `4.27 s` p95
- **Multi-Agent (`Arm C`):** `65%` accuracy, `10%` failures, `51,820` tokens, `11.48 s` p95
- Zero PII leaks across scrubbed traces (`tracePiiLeakCount = 0`).
