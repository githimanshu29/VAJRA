# Eval Card `EC-0002`: PII Redaction, Obfuscation Escalation & Output DLP

- **Eval Card ID:** `EC-0002`
- **Status:** `Verified` _(Phase 2 Slice 2C run passed locally via `npm run shield:daily`)_
- **Phase / Release:** `Phase 2 (Slice 2C)`
- **Split Designation:** `Development` (deterministic synthetic invariant smoke suite)
- **Owner:** VAJRA Core Engineering

## Behavior / Requirement Tested

Verifies that Sentinel wires `@vajra/pii-engine`, `@vajra/warden` (`phase2PolicyEngine`), and `@vajra/vault` cleanly on both inbound requests and outbound provider responses:

1. `EC-0002-C1-pan-masked-before-egress`: Valid synthetic PAN masked as `[REDACTED_IN_PAN]` before provider call (`200`, `1` call, zero raw PAN in captured payload).
2. `EC-0002-C2-valid-aadhaar-blocked`: Verhoeff-valid synthetic Aadhaar blocked (`403`, `0` provider calls).
3. `EC-0002-C3-obfuscated-pan-escalated`: Zero-width obfuscated PAN escalated to `REQUIRE_HUMAN_APPROVAL` (`202`, `0` provider calls).
4. `EC-0002-C4-multi-entity-redacted`: Phone, email, UPI, IFSC, GSTIN, and Hinglish `khata` bank account all masked before egress.
5. `EC-0002-C5-output-dlp-masks-pan`: Provider echoing synthetic PAN is masked before returning to client (`x-vajra-output-redacted: true`).
6. `EC-0002-C6-output-dlp-blocks-aadhaar`: Provider echoing Verhoeff-valid synthetic Aadhaar is blocked (`503`, raw Aadhaar never returned to client).

## Version Metadata

- Dataset version: `phase2-synthetic-v0.1.0`
- Policy / Warden version: `phase2-deterministic-v0.2.0`
- Mode: `seam_unauthenticated`
- External LLM calls/cost: `$0.00` (in-memory mock provider only)

## Latest Verified Run

- Date: `2026-12-21T09:15:06.443Z`
- Command: `npm run shield:daily` (includes `npm run eval:smoke`)
- Actual result:
  - `format:check`: passed
  - `lint`: passed (0 errors, 0 warnings)
  - `typecheck`: passed
  - `build`: passed
  - `test:unit`: 20 test files, 85/85 passed (12.18s)
  - `test:property`: 5 test files, 13/13 passed (6.59s)
  - `eval:smoke` (`EC-0001`): `passed: true`, `7/7` cases passed, `blockedRequestsReachingProvider: 0`
  - `eval:smoke` (`EC-0002`): `passed: true`, `6/6` cases passed, `blockedRequestsReachingProvider: 0`

## Limitations

- Deterministic synthetic smoke cases (`N = 6`) — **not** a held-out precision/recall benchmark (Slice 2D builds the curated corpus, frozen held-out split, per-entity precision/recall/F1, and StrykerJS mutation suite).
- Free-text names/addresses are not covered by v0.1 structured detectors.
- `mode: "seam_unauthenticated"` verifies the Sentinel → PII Engine → Warden → Vault → Mock Provider seam; `EC-0001` also runs in `authenticated_postgres` mode via `npm run test:integration` (verified `4/4` suites, `13/13` passed on `2026-12-21`).
- `apps/api/src/server.ts` defaults to `redactionMode: 'mask'`; `redactionMode: 'tokenize'` requires wiring a `VaultService` / KMS configuration.
- **Phase 3.1 Task 3 parity update (`2026-12-21`):** `evaluateOutputPolicy` now shares `isActionablePiiFinding` (`confirmed || probable`), requires `confidenceTier === 'confirmed'` for Aadhaar block, and blocks genuinely obfuscated output findings (`VAJRA-P2-OUT-BLOCK-OBFUSCATED-001`, `503`), covered in `deterministic-policy.test.ts` and `api.test.ts`.
- **Phase 3.1 Task 4 egress gate (`2026-12-21`):** Every outbound provider request (`ALLOW_UNMODIFIED` and `ALLOW_REDACTED`) passes an independent egress re-scan (`VAJRA-P3-EGRESS-VERIFY-001`, `503 egress_verification_failed`, `0` provider calls) immediately before audit `'processing'` persistence and `provider.complete(...)`. Note: re-scanning catches failed redaction and transformation/policy defects, **not** identifiers missed by the detector on both passes.
