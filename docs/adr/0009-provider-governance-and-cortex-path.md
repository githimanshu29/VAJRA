# ADR-0009: Provider Governance and Authoritative Cortex Execution Path

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/api`, `@vajra/database`, `@vajra/shared-types`, `@vajra/cortex`, `@vajra/lexicon`, `@vajra/redforge`

## 1. Decision — Authoritative Tenant/Application Provider Governance

External AI vendor selection is a **tenant/application governance boundary**, never a caller privilege.

- **Source of truth:** `public.provider_policies` (migration `014_provider_policies.sql`) scoped by `(tenant_id, application_id)` with `FORCE ROW LEVEL SECURITY` and `SELECT`-only grant for `app_runtime`. No raw credentials are stored in this table.
- **Default deny:** Missing policy (`403 provider_policy_missing`), disabled policy (`403 provider_policy_disabled`), or empty `allowed_providers` (`403 provider_not_allowed`) fail closed with zero outbound calls.
- **Caller narrowing only:** `metadata.preferredProvider` and `metadata.allowProviderFallback` can narrow within the registered policy; they can never authorize unlisted primary or fallback providers. Custom request headers (`x-vajra-provider`, `x-preferred-provider`) and model vendor prefixes (e.g., `openai/gpt-4o`) never influence provider routing.
- **No silent authorization fallback:** If the requested primary provider is not in `allowed_providers`, the request is rejected with `HTTP 403 provider_not_allowed`. Fallback to `allowed_fallback_providers` occurs only after an authorized primary provider fails with a retryable upstream error (`429`, `5xx`, timeout).
- **Uniform enforcement:** The shared resolver in `@vajra/shared-types` (`resolveAuthorizedProviderOrder`, `authorizeSingleProvider`) is enforced at:
  1. Sentinel `GET /v1/providers` and `POST /v1/chat/completions` (before Cortex and before egress).
  2. Defense-in-depth inside `createFailoverLlmProvider.complete()`.
  3. Cortex external adapters (`createAuthorizedCortexAdapter`, `createFailoverCortexAdapter` with `providerPolicy`).
  4. Lexicon embedding and reranking adapters (`createAuthorizedEmbeddingProvider`, `createPostgresLexiconRetriever` with `providerPolicy`).
- **Audit trail:** Actual execution metadata (`requestedProvider`, `selectedProvider`, `actualProvider`, `fallbackUsed`, `attemptedProviders`, `providerPolicyVersion`) is written to `audit_events.metadata.providerExecution` without raw prompt content or PII.

## 2. Decision — Authoritative Cortex Production Path

Earlier repository documentation could be misread as implying Sentinel runs the checkpointed LangGraph graph directly. Exact code inspection establishes two implementations:

| Capability                                             | `runCortexEvaluation` (`coordinator.ts`) — **LIVE SENTINEL PATH**                  | `createCortexGraph` / `invokeAuthorizedCortexGraph` (`graph.ts` + `authorized-runner.ts`) |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Called by Sentinel `apps/api/src/app.ts`               | **Yes** (line ~836, for `agentic_analysis` non-`BLOCK` requests)                   | No (exercised in unit & Testcontainers checkpoint tests)                                  |
| Real LLM calls via `CortexModelAdapter`                | **Yes** (`server.ts` injects `createFailoverCortexAdapter([groq, gemini])`)        | Yes (accepts same `CortexModelAdapter`)                                                   |
| Parallel 3-agent analysis                              | **Yes** (`Promise.all` for classifier, policy analyst, risk assessor)              | Yes (LangGraph parallel fan-out)                                                          |
| `PostgresSaver` checkpointing (`langgraph_checkpoint`) | No                                                                                 | **Yes** (verified in `checkpoint.integration.test.ts`)                                    |
| LangGraph `interrupt()`                                | No                                                                                 | **Yes**                                                                                   |
| Signed one-time Ed25519 approval resume (ADR-0006)     | **Yes** (`approval_grants` table + `POST /v1/approvals/:id/decide` + resubmission) | No (uses graph resume handle)                                                             |
| Final monotonic Warden decision (`maxRestriction`)     | **Yes** (`app.ts` enforces `maxRestriction` + `decision_monotonic_chk` in DB)      | Yes                                                                                       |
| Mandatory egress re-scan before provider call          | **Yes** (`app.ts` re-scans both `ALLOW_UNMODIFIED` and `ALLOW_REDACTED`)           | N/A (caller-managed)                                                                      |
| PII-scrubbed tracing (`CortexTracer`)                  | **Yes** (`app.ts` calls `cortex.tracer?.recordRun(...)`)                           | N/A (caller-managed)                                                                      |

### Decision Summary

- **Keep `runCortexEvaluation` as the single authoritative Sentinel execution path** (paired with stateless ADR-0006 `approval_grants` Ed25519 tokens and full resubmission re-verification — zero encrypted/raw payload checkpoint escrow, lower latency, deterministic re-auth/re-purpose/re-inspection/re-Warden/egress re-scan on every resume).
- `createCortexGraph` / `invokeAuthorizedCortexGraph` / `resumeAuthorizedCortexGraph` (`graph.ts`) are explicitly marked **`@experimental` non-production reference code** — do **not** claim Sentinel uses `PostgresSaver` interrupts.
- Live 20-case synthetic preliminary evidence (`task4-live-paced-groq-gemini-run-2026-12-22.md`): Deterministic Warden (`85%`, `2.28 ms` p95) outperformed Single-Agent (`75%`, `4.27 s` p95) and Multi-Agent (`65%`, `11.48 s` p95, `4.54×` tokens). Multi-agent remains opt-in / shadow-only until larger held-out evidence demonstrates gain. `cortex-three-arm.ts` now also evaluates a 4th arm (`arm_d_production_routed`) plus `agentDisagreementRate`.
- RedForge (`@vajra/redforge`) and future adversarial runs test **this exact Sentinel HTTP + `runCortexEvaluation` path** (never treating isolated graph tests as a substitute for gateway tests).

```mermaid
flowchart LR
  C[Client] --> S["Sentinel POST /v1/chat/completions"]
  S --> A["Argon2id Auth + Scope + Purpose"]
  A --> P["Provider Policy Gate (014 FORCE RLS)"]
  P --> I["PII Inspection (v0.4.0 / Worker Pool)"]
  I --> W["Deterministic Warden"]
  W -->|agentic_analysis & non-BLOCK| X["runCortexEvaluation (coordinator.ts) + Tool Gateway"]
  X --> M["maxRestriction (Tighten Only)"]
  W -->|deterministic_fast_path| M
  M -->|BLOCK| B["403 + Audit (0 Egress)"]
  M -->|REQUIRE_HUMAN_APPROVAL| H["202 Pending (ADR-0006 Ed25519 Resume)"]
  M -->|ALLOW_REDACTED| V["Vault Redact"]
  V --> E["Mandatory Egress Re-Scan"]
  M -->|ALLOW_UNMODIFIED| E
  E -->|Fail| F["503 Fail-Closed (0 Egress)"]
  E -->|Pass| G["Failover Provider (Allowlist Enforced)"]
  G --> O["Output DLP Inspection"]
  O --> R["200 + Audit (providerExecution)"]
```

## 3. Fail-Closed Test-Mode Guard

Unauthenticated test bypass (`allowUnauthenticatedForTests: true`) now requires **both** `VAJRA_ENV === 'test'` and `NODE_ENV === 'test'` via `assertTestBypassAllowed()` in `@vajra/config`. Even in that mode, external providers (`groq`, `gemini`, `openai`, etc.) still fail closed (`403 provider_policy_missing`) unless an explicit `providerPolicies` repository is supplied.
