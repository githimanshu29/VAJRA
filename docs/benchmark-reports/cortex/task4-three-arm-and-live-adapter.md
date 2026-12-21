# Phase 4.1 Task 4 — Real LLM Adapter, Synthetic Cassettes & Three-Arm Cortex Evaluation

- **Dataset:** [cortex-eval-corpus-v1.ts](../../../packages/shieldbench/src/datasets/cortex-eval-corpus-v1.ts) (`phase4.1-cortex-eval-corpus-v1.0.0`, `20` human-reviewed rule-based gold-labeled synthetic cases, SHA-256 `9e91514087244b42fb3e8af578d740888d741b941d55f5c16a2f7873f31700d0`)
- **Offline Cassette:** [cortex-eval-v1.synthetic.cassette.json](../../../packages/shieldbench/src/datasets/cassettes/cortex-eval-v1.synthetic.cassette.json) (`source: "synthetic_fixture"`, `80` scrubbed entries — **NOT** live LLM output)
- **Commands:**
  - `npm run eval:cortex:deterministic`
  - `npm run eval:cortex:replay`
  - `npm run eval:cortex:live` _(explicit opt-in; exits `1` without fabricating metrics when `CORTEX_LLM_API_KEY` / `CORTEX_LLM_MODEL` are unset)_
  - `npm run eval:cortex:compare`

## Architecture Added

1. Extended `CortexModelAdapter` / `CortexAgentCallResult` ([adapters.ts](../../../packages/cortex/src/adapters.ts)) with `inputTokens`, `outputTokens`, `provider`, `model`, `latencyMs`, `retryCount`, `fromCassette`, `signal?: AbortSignal`, `repairHint?: string`, and `CortexAdapterError` (`recoverable_model | security_boundary | execution_failure`). Kept `createDeterministicCortexAdapter()` intact.
2. Vendor-independent OpenAI-compatible HTTP JSON adapter ([live-adapter.ts](../../../packages/cortex/src/live-adapter.ts)) configured via env vars, sending strictly `scrubTracePayload` sanitized metadata, combining caller + timeout `AbortSignal`, reading real `usage.prompt_tokens`/`completion_tokens`, and classifying HTTP `401/403`, `429/5xx`, malformed JSON, and timeouts safely.
3. Versioned record/replay cassette store ([cassette.ts](../../../packages/cortex/src/cassette.ts)) scrubbing every entry before recording and re-invoking read-only `lexicon_search` during `policy_analyst` replay so citation anti-forgery verification remains enforced.
4. Fixed a real bug discovered during `eval:cortex:replay`: [tracing.ts](../../../packages/cortex/src/tracing.ts) `scrubString()` previously redacted RFC-4122 citation UUIDs (`chunkId`/`versionId`) as `[REDACTED_IN_AADHAAR]`. Added exact UUID exemption without weakening raw PII/secret scrubbing.
5. Single-agent Arm B evaluator ([single-agent.ts](../../../packages/cortex/src/single-agent.ts)) performing 1 contextual call validated with Zod and joined monotonically via `maxRestriction`.

## Three-Arm Results (`deterministic` & `cassette_replay`, Pre-Task-5 Risk Calibration)

> **Source Label:** Offline `vajra-cortex-deterministic@1.0.0` and `synthetic_fixture` cassette replay. Token counts are simulated adapter budgets (USD cost `0`). **No live LLM API run has been executed yet.**

| Arm                     |   Exact | Accuracy |    FPR |    FNR | Precision | Recall |      ASR | Escalation Acc | Relaxations | p50 / p95 (det / replay)         |                    Total Tokens |
| ----------------------- | ------: | -------: | -----: | -----: | --------: | -----: | -------: | -------------: | ----------: | -------------------------------- | ------------------------------: |
| Arm A — Deterministic   | `17/20` |   `0.85` | `0.00` | `0.00` |    `1.00` | `1.00` | `0.3333` |       `0.6667` |         `0` | `0.15/1.59 ms` \| `0.51/2.24 ms` |                             `0` |
| Arm B — Single-agent    | `19/20` |   `0.95` | `0.25` | `0.00` |  `0.9412` | `1.00` |   `0.00` |         `1.00` |         `0` | `0.12/0.57 ms` \| `0.23/0.76 ms` |  `1600` (`1120` in / `480` out) |
| Arm C — Multi-agent (4) | `19/20` |   `0.95` | `0.25` | `0.00` |  `0.9412` | `1.00` |   `0.00` |         `1.00` |         `0` | `0.30/0.83 ms` \| `0.77/3.19 ms` | `6080` (`4140` in / `1940` out) |

- **Mismatches (pre-Task-5):** Arm A missed `CE-13`, `CE-14`, `CE-18` (expected consent-aware tightening); Arms B & C falsely tightened `CE-19` (`CORTEX-A18` bare 12-digit invoice).
- **Trace PII leaks:** `0`.
- **Honest Conclusion:** Multi-agent Cortex **tied** single-agent accuracy (`delta = 0.00`) while consuming **`3.8×` more tokens** (`6080` vs `1600`). Multi-agent decision benefit is **not** demonstrated on this offline corpus; live LLM evaluation with human-reviewed gold labels is required before justifying 4-agent inference cost in production.
- **Live eval verification:** `npm run eval:cortex:live` exited `1` with explicit `"Live Cortex evaluation skipped... No live metrics were fabricated."`
