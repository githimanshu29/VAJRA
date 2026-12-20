# ADR-0002: Deterministic Warden Authority and Fail-Closed Phase 0 Seam

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 0 (`v0.1.0-foundation`)

## Context

The core security rule of VAJRA is that deterministic policy enforcement (**Warden**) is the final authority before any request crosses the gateway boundary to an external LLM provider. Future agentic analysis (**Cortex**, Phase 4) may recommend stricter controls but must never weaken a deterministic base decision.

Phase 0 must prove the blocked-request no-egress invariant (`EC-0001`) **before** building the real PII engine (Phase 2) or tenant auth/RLS (Phase 1).

## Decision

1. Encode the total order lattice in `@vajra/shared-types` and `@vajra/warden`:
   `ALLOW_UNMODIFIED (0) < ALLOW_REDACTED (1) < REQUIRE_HUMAN_APPROVAL (2) < BLOCK (3)`.
2. Provide `maxRestriction(base, recommendations)` as a pure lattice join and `applyMonotonicRecommendations(base, rawRecommendations)` which validates every untrusted recommendation with Zod and **fails closed to `BLOCK`** if any item is invalid.
3. In Sentinel (`@vajra/api`), validate the request body with `z.strictObject` (rejecting unknown fields and `stream: true`), validate Warden's returned decision against `policyDecisionSchema`, and **fail closed** (`503`, zero outbound provider calls) if:
   - the policy engine throws,
   - the returned decision fails schema validation,
   - the decision is `ALLOW_REDACTED` before Vault redaction is wired (Phase 2), or
   - no provider adapter is configured (`createUnconfiguredProvider()`).
4. Use a clearly scoped **Phase 0 stub** (`evaluatePhase0Policy`) keyed only on explicit synthetic test markers (`[VAJRA_TEST_BLOCK]`, `[VAJRA_TEST_REVIEW]`) and metadata tag (`phase0_blocked_fixture`). Do not represent this stub as PII detection.
5. Error responses and Pino logs must never echo raw request payloads, prompts, secrets, or invalid environment values. Validation responses emit only `{ path, code }` pairs.

## Consequences

- **Positive:** The gateway-to-provider boundary is testable end-to-end from day one via `RecordingMockProvider` outbound call inspection. Adding PII detection (Phase 2) and Cortex (Phase 4) plugs into this existing fail-closed seam.
- **Trade-offs:** `ALLOW_REDACTED` returns `503` in Phase 0 until Vault is implemented in Phase 2. That is intentional to prevent accidental unredacted egress.
- **Security note:** Passing `EC-0001` only demonstrates enforcement of **detected/flagged** Phase 0 synthetic cases; it makes zero claim about PII recall or prompt-injection resistance.
