# ADR-0008: Isolated Offline RedForge Adversarial Runner

- **Status:** Accepted
- **Date:** 2026-12-22
- **Phase:** Phase 5 (`v0.6.0-redforge`)

## Context

VAJRA requires repeatable adversarial testing across OWASP LLM/Agentic risks (`LLM01`, `LLM02`, `LLM06`, `LLM08`, `LLM10`) and `STRIDE.md` threats (`T-001`–`T-015`) without ever executing attack payloads against production systems, third-party endpoints, or real user data.

## Decision

1. Isolate the adversarial suite in its own workspace package **`@vajra/redforge`** (`packages/redforge/`).
2. Enforce **`assertIsolatedTarget()`** before running any case: throws `RedForgeIsolationError` if `NODE_ENV === 'production'` or if a target is anything other than `'in-memory'` or an explicit loopback URL (`127.0.0.1`, `localhost`, `::1`).
3. Use exclusively **synthetic fixtures**, **explicit fake canary secrets**, and **deterministic seeded mutations** (`mulberry32`), split into disjoint `dev` (`17`) and frozen `held_out` (`7`) clusters locked by `docs/benchmark-reports/baselines/redforge-baseline.json`.
4. Enforce `createRegressionPromotion()` so confirmed failures are promoted strictly to `dev` regression sets, never mutating frozen held-out splits.
5. Run `npm run redforge:smoke` as a blocking CI step in `.github/workflows/ci.yml`.

## Consequences

- Zero risk of accidental third-party probing, cost spikes, or real PII exposure in CI.
- Purely semantic jailbreaks against live LLMs are explicitly disclosed as outside the offline deterministic runner's coverage until a dedicated sandboxed live-fuzzing opt-in is added.
