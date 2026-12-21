# Eval Card `EC-0006`: Cortex Monotonic Authority, Scrubbed Tracing, Faults & Ablation

- **Eval Card ID:** `EC-0006`
- **Status:** `Verified` _(local run on `2026-12-21` via `npm run eval:cortex`)_
- **Phase / Release:** `Phase 4 (v0.5.0-cortex)`
- **Dataset:** `phase4-cortex-ablation-v1.0.0` (`18` paired synthetic cases + `3` fault trials)
- **Owner:** VAJRA Core Engineering

## Behaviors Tested

1. **Monotonic authority:** Cortex never relaxes deterministic Warden decisions (`observedRelaxationCount = 0`).
2. **Consent-aware tightening:** Cortex tightens risk when structured consent records indicate `hasActiveConsent: false` alongside obfuscation or ambiguous findings.
3. **PII-scrubbed tracing:** Raw Aadhaar, PAN, obfuscated PAN, phone, bank account, and split PAN canaries injected into trace inputs never survive `scrubTracePayload()`.
4. **Fail-closed fault handling:** Invalid agent outputs and forged Lexicon citations fail closed to `BLOCK`; token budget exhaustion escalates to `>= REQUIRE_HUMAN_APPROVAL`.
5. **Paired latency & budget tracking:** Reports deterministic vs Cortex `p50`/`p95` latency and simulated budget token usage.

## Summary Metrics (`2026-12-21T16:18:41.019Z`)

| Metric                                | Observed               | Target / Invariant |
| ------------------------------------- | ---------------------- | ------------------ |
| `pairedCaseCount`                     | `18`                   | `>= 16`            |
| `observedRelaxationCount`             | `0`                    | `0`                |
| `cortexTightenedCount`                | `4`                    | informational      |
| `cortexTightenedWithoutConsentCount`  | `4`                    | `>= 1`             |
| `tracePiiLeakCount`                   | `0`                    | `0`                |
| `invalidOutputFailClosedCount`        | `1 / 1`                | `1 / 1`            |
| `forgedCitationFailClosedCount`       | `1 / 1`                | `1 / 1`            |
| `budgetFaultEscalatedCount`           | `1 / 1`                | `1 / 1`            |
| Deterministic latency (`p50` / `p95`) | `0.15 ms` / `5.42 ms`  | informational      |
| Cortex latency (`p50` / `p95`)        | `0.39 ms` / `10.97 ms` | informational      |
| Simulated tokens (total / avg)        | `5472` / `304`         | budget counter     |

## Related Phase 4 Verification Suites

- **LangGraph interrupt/resume & non-relaxation:** `packages/cortex/tests/graph.test.ts`
- **Isolated `langgraph_checkpoint` + cross-tenant resume denial + retention prune:** `packages/cortex/tests/checkpoint.integration.test.ts`
- **Ed25519 approval tokens & concurrent double-submit (`[200, 409]`, `1` provider call):** `packages/auth/tests/approval-token.test.ts`, `apps/api/tests/approval-resume.test.ts`, `apps/api/tests/approvals.integration.test.ts`
- **Sentinel `agentic_analysis` wiring & fail-closed exception test:** `apps/api/tests/cortex-wiring.test.ts`

## Known Limitations

- Uses the offline deterministic baseline adapter (`vajra-cortex-deterministic@1.0.0`), not a live external LLM — token figures are simulated budget counters, and results do **not** establish live LLM semantic reasoning quality.
- `CORTEX-A18` (`'Invoice ref 202612219999.'`, `hasActiveConsent: false`) shows an over-tightening tradeoff worth documenting honestly: see [phase4-cortex-ablation.md](../benchmark-reports/phase4-cortex-ablation.md).
- Cold first-case warmup dominates both `p95` latencies (`5.42 ms` / `10.97 ms`) across `N = 18` cases.

## Phase 4.1 Addendum (Tasks 4–7)

- **Historical Phase 4 table above is preserved unmutated.**
- **Task 4:** Added vendor-independent OpenAI-compatible HTTP adapter, synthetic record/replay cassettes, single-agent Arm B evaluator, and `eval:cortex:{deterministic,replay,live,compare}` — see [task4-three-arm-and-live-adapter.md](../benchmark-reports/cortex/task4-three-arm-and-live-adapter.md).
- **Task 5:** Calibrated risk scoring fixed `CORTEX-A18` (`ALLOW_UNMODIFIED -> ALLOW_UNMODIFIED`, `0.10` low risk) with explicit 5-state consent and itemized `riskContributions` — see [task5-risk-calibration.md](../benchmark-reports/risk-calibration/task5-risk-calibration.md).
- **Task 6:** Recoverable malformed output now performs bounded retry/repair and escalates to `REQUIRE_HUMAN_APPROVAL` if still invalid; `security_boundary_violation` and `forged_citation` remain immediate `BLOCK` with `0` retries — see [task6-and-7-failure-and-budgets.md](../benchmark-reports/cortex/task6-and-7-failure-and-budgets.md).
- **Task 7:** Unified pre-dispatch `isStepBudgetExhausted` (`>=`) and post-execution `isOverBudget` (`>`) across `coordinator.ts` and `graph.ts`, with reservation-first step/model/tool/retry/token/time/cost tracking.
