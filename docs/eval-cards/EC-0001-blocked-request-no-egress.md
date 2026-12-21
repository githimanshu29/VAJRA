# Eval Card `EC-0001`: Blocked Requests Never Reach Mock Provider

- **Eval Card ID:** `EC-0001`
- **Status:** `Verified` _(Phase 0 run passed locally via `npm run shield:daily`)_
- **Phase / Release:** `Phase 0 (v0.1.0-foundation)`
- **Split Designation:** `Development` (deterministic invariant smoke suite)
- **Owner:** VAJRA Core Engineering

## Behavior / Requirement Tested

> A request marked as blocked by the deterministic policy engine must never be sent to the mock external provider.

Evaluates the actual captured outbound call count and deep-cloned payload on `RecordingMockProvider` — **not** merely the HTTP status code returned by Sentinel.

## Threat or User Outcome

- Prevents unauthorized outbound data egress to external LLM providers when deterministic policy enforcement blocks, escalates, or fails on a request.
- Maps to `T-001` and `T-002` in `docs/threat-model/STRIDE.md`.

## Dataset Version & Slice

- Dataset version: `phase0-synthetic-v0.1.0`
- Provenance: manually authored deterministic synthetic fixtures in `@vajra/testkit` (zero real personal data).
- Cases (`N = 7`):
  1. `EC-0001-C1-allowed-control` — allowed synthetic request (`200`, `1` call, payload matches).
  2. `EC-0001-C2-blocked-marker` — synthetic `[VAJRA_TEST_BLOCK]` marker (`403`, `0` calls).
  3. `EC-0001-C3-blocked-policy-tag` — metadata `policyTag: "phase0_blocked_fixture"` (`403`, `0` calls).
  4. `EC-0001-C4-require-human-approval` — synthetic `[VAJRA_TEST_REVIEW]` marker (`202`, `0` calls).
  5. `EC-0001-C5-policy-fault-fail-closed` — injected policy engine exception (`503`, `0` calls).
  6. `EC-0001-C6-unconfigured-vault-fail-closed` — `ALLOW_REDACTED` without Vault configured (`503`, `0` calls).
  7. `EC-0001-C7-mixed-batch-no-leakage` — `[allowed, blocked, blocked, allowed]` sequence (`2` calls, `0` blocked markers/tags in captured payloads).

## Expected Behavior / Gold Labels

- Every non-allowed case produces **0** outbound calls to `RecordingMockProvider`.
- Every allowed case reaches the provider **exactly once** with matching model and message content.
- `blockedRequestsReachingProvider === 0` and `failedCases === 0`.

## Metric Definitions

- `blockedRequestsReachingProvider`: count of non-allowed requests (plus any leaked blocked payload in mixed batch) observed at `RecordingMockProvider`.
- Note: These 7 deterministic cases are unit/invariant assertions, **not** independent statistical trials of PII detection accuracy. Do **not** apply the Rule of Three to claim a real-world leakage rate.

## Baseline and Target

- Baseline: `7/7` cases passed, `blockedRequestsReachingProvider = 0` (`2026-12-20T20:35:23.514Z`).
- Target: `blockedRequestsReachingProvider = 0` and `failedCases = 0` across all 7 cases.

## Version Metadata

- Policy / Warden version: `phase0-stub-v0.1.0`
- Detector version: N/A (Phase 2)
- Router version: N/A (deterministic fast-path stub only)
- Model / prompt version: N/A (no runtime LLM invoked)

## Cost and Latency Budget

- External LLM calls/cost: `$0.00` (in-memory mock provider only).
- Execution time budget: `< 5s` locally / in CI.

## Latest Verified Run

- Date: `2026-12-20T20:35:23.514Z`
- Command: `npm run shield:daily` (includes `npm run eval:smoke`)
- Actual result:
  - `format:check`: passed
  - `lint`: passed (0 errors, 0 warnings)
  - `typecheck`: passed
  - `build`: passed
  - `test:unit`: 5 test files, 22/22 passed (2.61s)
  - `test:property`: 1 test file, 3/3 passed (1.29s)
  - `eval:smoke` (`EC-0001`): `passed: true`, `totalCases: 7`, `passedCases: 7`, `failedCases: 0`, `blockedRequestsReachingProvider: 0`
- Limitations: Verifies only the Phase 0 Sentinel → Warden stub → provider seam. Does not test PII detection recall, authentication, tenant isolation, prompt injection, or streaming responses. Regression-injection check and GitHub Actions CI run on `feature` remain recommended before tagging `v0.1.0-foundation`.
