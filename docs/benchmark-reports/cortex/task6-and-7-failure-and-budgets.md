# Phase 4.1 Tasks 6 & 7 — LLM Failure Classification & Unified Step/Resource Budgets

## Task 6 — LLM Failure Classification Semantics

### Root Cause

Both `coordinator.ts` and `graph.ts` mapped any Zod schema error or transient malformed model output directly to hard `BLOCK`, retried `security_boundary` exceptions, and did not pass an `AbortSignal` to actually cancel in-flight calls on timeout.

### Changes Implemented

- Added shared [failure-policy.ts](../../../packages/cortex/src/failure-policy.ts) used by both `coordinator.ts` and `graph.ts`:
  - **Class A (`recoverable_model`):** malformed JSON, Zod mismatch, invalid citation format, HTTP `429`/`5xx` → bounded retry with exponential backoff + jitter + `repairHint` → if still invalid, escalate to `maxRestriction(baseDecision, ['REQUIRE_HUMAN_APPROVAL'])` (`failedClosed: true`, never implicit allow, never relaxes `BLOCK`).
  - **Class B (`security_boundary_violation` / `forged_citation`):** unauthorized tool, tenant crossing, secret access, forged citation hash → **immediate `BLOCK`, zero retries**.
  - **Class C (`execution_failure`):** budget exhausted, timeout, auth outage, adapter error, checkpointer failure → never authorize egress without a valid Warden decision; `AbortSignal` fires immediately on timeout/exhaustion.
- Added `'security_boundary_violation'` and optional `retriesUsed` to `cortexEvaluationResultSchema` ([cortex.ts](../../../packages/shared-types/src/cortex.ts)).
- Verified all scenarios in [failure-semantics.test.ts](../../../packages/cortex/tests/failure-semantics.test.ts) (`5/5` passed): malformed once → repaired, persistent malformed → `REQUIRE_HUMAN_APPROVAL`, invalid citation format once → repaired, `security_boundary` → `BLOCK` with `1` call (`0` retries), timeout fires `AbortSignal`, checkpointer error fails closed.

## Task 7 — Unified Step & Resource Budgets

### Root Cause

`graph.ts` `join` checked `state.stepsUsed >= budget.maxSteps`, whereas `graph.ts` `validate_and_warden` and `coordinator.ts` checked `stepsUsed > budget.maxSteps` — creating a 1-step boundary discrepancy.

### Changes Implemented

- Added shared [budget.ts](../../../packages/cortex/src/budget.ts):
  - `isStepBudgetExhausted(stepsUsed, maxSteps)` (`stepsUsed >= maxSteps`) — single authoritative pre-dispatch check used identically across `coordinator.ts`, `graph.ts` `join`, and `graph.ts` `run_remediation`.
  - `isOverBudget(usage, budget)` — single authoritative post-execution overflow check (`>`).
  - `createBudgetTracker(budget, parentSignal)` — reservation-first tracker with separate counters for **graph steps, model calls, tool calls, retries, tokens, wall-clock time, and cost (`maxCostUsd`)**, firing `abortController.abort()` on any breach.
- Parallel fan-out reserves `3` steps before launching `[classifier, policy_analyst, risk_assessor]` in `coordinator.ts`, and `prepare` conditional edges skip fan-out in `graph.ts` when `maxSteps < 3`.
- Verified in [budget.test.ts](../../../packages/cortex/tests/budget.test.ts): `maxSteps=2` blocks all parallel branches, `maxSteps=3` blocks remediation consistently in both `coordinator.ts` and `graph.ts`, `maxSteps=4` and `maxSteps=5` succeed identically in both, and token/cost/time exhaustion aborts cleanly.
