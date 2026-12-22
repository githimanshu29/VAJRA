# ADR-0012: Cross-Message, Cross-Role & Obfuscated PII Detection (`v0.5.0`)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/pii-engine`, `@vajra/vault`, `@vajra/warden`, `@vajra/shieldbench`

## Context

Three gaps were confirmed in `@vajra/pii-engine` `v0.4.0`:

1. `in_phone` rejected dotted and parenthesized Indian mobile formats (e.g., `+91.98765.43210`).
2. `inspectChatMessages()` capped cross-message edges at `64` UTF-16 code units and inspected adjacent same-role pairs only, allowing 3-message or cross-role splits to evade detection.
3. No bounded detectors existed for English digit words, obfuscated emails (`name at domain dot com`), reversed PAN-like tokens, or bounded Base64/Hex encoded PII.

## Decision

1. Extend `in_phone` to allow `.`, `-`, whitespace, and `(+91)`/`(91)` prefixes while adding strict dot/digit negative lookarounds so versions, floats, and IPv4s do not match.
2. Replace pair-only cross-message scanning with a configurable bounded sliding window (`crossMessageWindowChars = 256`, clamped `64..2048`; `crossMessageMaxSpanMessages = 5`, clamped `2..16`; `enableCrossRoleInspection = true` by default). Each contributing message keeps its role and exact UTF-16 `[start, end)` projection so Vault redacts fragments inside their source messages, followed by mandatory egress re-scan.
   - Frozen `pii-corpus-v2` explicitly evaluates its historical Phase 3.1 contract (`enableCrossRoleInspection: false`) without mutating frozen held-out labels; live Sentinel runs with `true`.
3. Add `packages/pii-engine/src/obfuscation-detectors.ts` with strict size/candidate bounds (`MAX_ENCODED_CANDIDATES = 32`, Base64 `12..256`, Hex `16..256`, printable ASCII only, inline `data:...;base64,` skipped) and calibrated tiers (`confirmed` vs `probable` vs `possible`).

## Explicit Limitations

- Non-English digit words (Hindi/regional transliterations), nested/compressed/ROT13/XOR encodings, blobs `>256` chars, and non-Devanagari mixed Indic digits (`GAP-PII-003`) remain unsupported.
- Cross-message windows do not bridge interior messages longer than `crossMessageWindowChars` or combine messages across tenants or distinct conversations.
