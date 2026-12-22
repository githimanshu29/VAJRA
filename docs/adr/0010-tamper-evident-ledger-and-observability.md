# ADR-0010: Tamper-Evident Ledger and Privacy-Scrubbed Observability

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/ledger`, `@vajra/config`, `@vajra/database`, `@vajra/api`

## Context

Phase 6 requires tamper-evident audit evidence with external signing/anchoring and cross-system observability (OpenTelemetry, Pino redaction, Sentry, operational dashboards, runbooks) without introducing raw PII, secrets, or unredacted payloads into telemetry or PostgreSQL.

## Decision

1. **Tamper-Evident (not Tamper-Proof) Ledger (`015_phase6_ledger_and_anchors.sql`):**
   - `public.ledger_events` uses per-tenant strictly contiguous `seq_num`, `pg_advisory_xact_lock` serialization, UTF-16 locale-independent canonical JSON SHA-256 chaining (`GENESIS_PREV_HASH = '0'.repeat(64)`), and `FORCE RLS`. `app_runtime` gets `SELECT, INSERT` only; `worker_runtime` gets `SELECT` only. No `UPDATE`/`DELETE` grants exist for any runtime role.
   - `public.ledger_events.request_id` intentionally omits an FK to `processing_requests` so Phase 7 deletion sagas can remove request rows without breaking pseudonymous hash-chain history.
   - `public.ledger_anchors` stores domain-separated SHA-256 Merkle roots (`0x00` leaf / `0x01` internal) signed by **external Ed25519 keys** held strictly outside PostgreSQL. `app_runtime` is `SELECT`-only; `worker_runtime` is `SELECT, INSERT`.
   - External anchor receipts live in `ExternalAnchorSink`. Dev/tests use `createInMemoryWormAnchorSink()` (write-once, no delete/overwrite); production deployments must swap in independently administered retention-locked storage (e.g., S3 Object Lock Compliance Mode / GCS Bucket Lock) outside DB admin credentials.
   - Sentinel exposes `GET /v1/ledger/events` and `GET /v1/ledger/verify` (scope `audit:read`, tenant-scoped).

2. **Observability & Zero-PII Scrubbing (`packages/config/src/telemetry.ts` & `logger.ts`):**
   - Integrates `@opentelemetry/api` + W3C `traceparent` generation/propagation across HTTP → `provider.complete({ traceparent })` → `ledger_events.trace_id`.
   - Every span attribute, OTLP export payload, Sentry error event, and Pino log passes strict scrubbing/redaction covering API keys (`gsk_*`, `sk_*`, `lsv2_*`, `AIza*`, `vajra_*`), PEM keys, `approvalToken`, `nonce`, `keyHash`, PAN, Aadhaar, mobile numbers, and emails.
   - Exposes `GET /v1/metrics` (scope `audit:read`) in Prometheus text exposition format backed by `grafana-vajra-dashboard.json`.

## Limitations

- `createInMemoryWormAnchorSink()` is a local/test WORM simulation; external S3 Object Lock / GCS Bucket Lock integration and automated periodic anchor scheduling belong to production deployment / Phase 7 workers.
- Sentry integration uses a scrubbed `ErrorReporter` seam ready for `@sentry/node` `beforeSend` transport wiring when a production DSN is provisioned.
- `GET /v1/metrics` is scoped behind `audit:read` by default to prevent unauthenticated information disclosure.
