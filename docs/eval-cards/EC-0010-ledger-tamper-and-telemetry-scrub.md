# Eval Card `EC-0010`: Ledger Tamper Detection & Telemetry PII Scrubbing

- **Eval Card ID:** `EC-0010`
- **Status:** `Verified` _(Phase 6, `2026-12-22`)_
- **Scope:** `@vajra/ledger`, `@vajra/config`, `@vajra/api`, Testcontainers PostgreSQL `000–015`

## Properties Tested

1. Canonical UTF-16 SHA-256 hash-chain determinism and domain-separated Merkle tree root (`0x00` leaf / `0x01` internal).
2. Ed25519 external root signing and verification (private keys outside DB).
3. WORM external anchor sink refuses overwrites and detects DB-vs-external anchor divergence.
4. Detection of all controlled tampering classes: event field mutation (`event_hash_mismatch`), row deletion/gap (`sequence_gap_or_duplicate`), forged anchor signature (`anchor_signature_invalid`), unknown key (`anchor_key_unknown`), and missing external receipt (`external_anchor_missing`).
5. PostgreSQL `FORCE RLS`, role separation (`app_runtime` vs `worker_runtime`), `42501` denial on `UPDATE`/`DELETE` and anchor forgery, and advisory-lock serialization of concurrent appends.
6. End-to-end W3C `traceparent` correlation API → provider → Ledger, and zero raw PII/API-key/approval-token/PEM/nonce leakage across Pino logs, OTel spans/OTLP payloads, Sentry error events, metrics, and ledger metadata.

## Test Suites

- `packages/ledger/tests/ledger.test.ts`
- `packages/ledger/tests/ledger.integration.test.ts` (Testcontainers `pgvector:0.8.7-pg17`)
- `packages/config/tests/telemetry.test.ts`
- `apps/api/tests/ledger-and-telemetry.test.ts`

## Known Limitations

- Design is **tamper-evident**, not tamper-proof.
- `createInMemoryWormAnchorSink()` is a dev/test adapter; production requires independently administered retention-locked storage (S3 Object Lock / GCS Bucket Lock).
- Automated periodic anchoring worker schedule is deferred to Phase 7 (`pg-boss`).
