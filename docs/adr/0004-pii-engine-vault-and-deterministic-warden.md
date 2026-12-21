# ADR-0004: Offset-Mapped PII Engine, Vault Envelope Encryption, and Phase 2 Deterministic Warden

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 2 (`v0.3.0-warden`)

## Context

Phase 2 replaces the Phase 0 synthetic-marker policy stub with real structured Indian PII detection, reversible/irreversible redaction, obfuscation escalation, outbound response DLP, and quantitative evaluation via ShieldBench (`EC-0002`, `EC-0003`) and StrykerJS mutation testing.

Three core engineering constraints drive the design:

1. **Zero LLM dependency for PII detection / Warden enforcement**: detection, validation, redaction, and deterministic policy rules must work offline with bounded CPU cost and deterministic output.
2. **Original-preserving inspection**: obfuscation transforms (NFKC, zero-width stripping, confusable/digit folding) must never mutate the caller's original text or lose exact UTF-16 code-unit spans (`surrogate pair` and combining-mark safe).
3. **Privacy-by-default data boundaries**: raw PII values must never appear in `PiiFinding` metadata, Warden decisions, Pino logs, error responses, or outbound provider `metadata`.

## Decision

1. **Offset-Mapped PII Engine (`@vajra/pii-engine`):**
   - Build four inspection views (`raw`, `nfkc`, `zero_width_stripped`, `confusable_folded`) retaining exact `OriginalSpan` mappings back to UTF-16 indices in the unmodified input.
   - Cluster combining diacritics and never split UTF-16 surrogate pairs. Use a `Set<number>` for zero-width code points (avoiding misleading regex character classes).
   - Detect 8 structured Indian identifier categories (`IN_GSTIN`, `IN_PAN`, `IN_AADHAAR`, `IN_IFSC`, context-cued `IN_BANK_ACCOUNT` incl. Hinglish `khata`, `EMAIL`, allowlisted `IN_UPI`, `IN_PHONE`) with deterministic checksum/format validators (Verhoeff `D5`, GSTIN mod-36 + state codes, PAN holder codes, Indian mobile prefix rules).
   - Fix `IN_UPI` trailing-period boundary (`v0.1.1`): use `(?![A-Za-z0-9-])(?!\.[A-Za-z0-9])` so sentence-final UPI IDs (`name@okaxis.`) are detected while domain extensions (`.com`, `.co.in`) remain rejected.
   - Resolve overlaps deterministically (`validationStatus` → `sensitivity` → entity precedence, e.g., `IN_GSTIN` over embedded `IN_PAN` → span length → confidence → view cleanliness → start offset).
   - Emit metadata-only `PiiFinding` objects — zero raw matched text.

2. **Vault Redaction & Envelope Encryption (`@vajra/vault`):**
   - Support two explicit modes: irreversible placeholder masking (`[REDACTED_<ENTITY>]`, Sentinel's safe default) and reversible opaque tokenization (`<<VAJRA_TOK_<ENTITY>_<16hex>>>`).
   - Enforce strict span validation (non-overlapping, in-bounds, ascending/normalized) before slicing so untouched text outside selected spans is byte-identical.
   - Encrypt tokenized mappings with **AES-256-GCM envelope encryption**: fresh per-record 32-byte DEK, 12-byte IV, 16-byte tag, AAD bound to `{ layer, tenantId, requestId, purpose }`, key rotation via `KeyManagementService` (`activeKeyId` + keyring), and buffer zeroization after use.
   - Default to fail-closed re-identification: provider responses are never auto-re-identified; `vault.reidentify(...)` requires explicit Zod-validated tenant- and request-bound authorization.

3. **Phase 2 Deterministic Warden & Output DLP (`@vajra/warden` + `@vajra/api`):**
   - Preserve Phase 0 synthetic marker rules (`VAJRA-P0-*`) and keep `PolicyEngine.evaluateWithInspection(...)` optional for backward compatibility.
   - Enforce monotonic tightening via `maxRestriction(...)`:
     - Verhoeff-valid `IN_AADHAAR` → `BLOCK` (`VAJRA-P2-BLOCK-AADHAAR-001`).
     - `IN_BANK_ACCOUNT` (`unknown`) → `ALLOW_REDACTED` (`VAJRA-P2-REDACT-BANK-001`).
     - Valid `high` / `restricted` PII → `ALLOW_REDACTED` (`VAJRA-P2-REDACT-HIGH-001`).
     - Obfuscation + any finding → `REQUIRE_HUMAN_APPROVAL` routed to `agentic_analysis` (`VAJRA-P2-OBFUSCATION-001`).
     - Ambiguous invalid-checksum format matches → routed to `agentic_analysis` (`VAJRA-P2-AMBIGUOUS-INVALID-001`) instead of `deterministic_fast_path`.
   - Strip caller `metadata` before provider egress using `providerChatCompletionPayloadSchema`.
   - Apply deterministic Output DLP (`evaluateOutputPolicy`) to Zod-validated provider responses: block Verhoeff-valid `IN_AADHAAR` (`503 output_policy_violation`), mask other actionable PII (`x-vajra-output-redacted: true`).
   - Default `apps/api/src/server.ts` to `'mask'` mode so no external KMS is required to fail safe; requesting `redactionMode: 'tokenize'` without a `VaultService` fails closed (`503 redaction_unavailable`).

4. **ShieldBench & Mutation Verification:**
   - Freeze a 520-case synthetic corpus (`phase2-pii-corpus-v1.0.0`, 310 dev / 210 held-out, disjoint `clusterId`s, SHA-256 locked) in `@vajra/shieldbench` for per-entity precision/recall/F1 tracking (`EC-0003`) alongside `EC-0001` and `EC-0002`.
   - Run StrykerJS (`@stryker-mutator/core` + `@stryker-mutator/vitest-runner`) on critical Warden, PII Engine, and Vault logic with `ignoreStatic: true` (excluding static lookup-table constant entries whose behavior is verified by deterministic checksum vectors).

## Consequences

- **Positive:** Structured Indian PII enforcement, Unicode obfuscation escalation, AES-256-GCM envelope encryption, Output DLP, and reproducible per-entity benchmarking now run locally with zero external LLM cost.
- **Trade-offs & Known Gaps:**
  - Free-text names and addresses (especially Hinglish) are not detected by v0.1 structured regex detectors (planned for later model-assisted/NER layers).
  - Space-separated PAN (`ABCPZ 1234 K`) is not yet normalized prior to detection and remains intentionally tracked in `EC-0003`.
  - Conservative `IN_AADHAAR` matching flags hyphenated 4-4-4 UUID substrings in `dev` as `validationStatus: 'invalid'` (`0` validation false positives) rather than weakening recall against Verhoeff-valid Aadhaar values embedded in UUID-shaped text.
  - `InMemoryTokenMappingStore` and `createLocalEnvKms` are dev/test implementations; production KMS and encrypted Postgres/Redis mapping persistence remain follow-ups.
