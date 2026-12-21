# ADR-0011: Deletion Saga, Transactional Outbox, `pg-boss` Worker, and SDK

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/database`, `@vajra/worker`, `@vajra/api`, `@vajra/sdk`

## Context

Phase 7 backend requires idempotent DPDP-aligned data-principal erasure with partial-failure visibility, retries/dead-lettering, a public TypeScript SDK with Express 5 middleware, and container/load/chaos assets — while leaving the frontend dashboard open for a dedicated tooling/architecture discussion.

## Decision

1. **Migration `016_phase7_deletion_and_outbox.sql`:**
   - `public.deletion_jobs` stores **only** HMAC-SHA256 `data_principal_ref` (`dp_v1_<64hex>`), step-level JSON progress, retry counters, and a hard PostgreSQL CHECK constraint `provider_deletion_claimed = false` so VAJRA never falsely claims unverified external LLM vendor erasure.
   - `public.outbox_events` records the dispatch intent atomically in the same transaction as `deletion_jobs` insertion.
   - Narrow `worker_runtime` privileges: `SELECT` + column-level `UPDATE (data_principal_ref)` on `processing_requests` (preserving immutable `security_decisions`/`audit_events` FKs!), `SELECT, DELETE` on `consent_records`, and `SELECT, UPDATE` on job/outbox lifecycle columns — all scoped by `FORCE RLS`.
2. **Idempotent Saga & `pg-boss` v12 (`@vajra/worker`):**
   - `drainTenantOutboxBatch()` relays pending outbox rows to `pg-boss` v12 with `singletonKey: <tenantId>:<jobId>` and dead-letter queue `data_principal_deletion.dead_letter`.
   - `executeDeletionSaga()` skips already-completed steps on retry, treats completed jobs as strict no-ops on replay, transitions exhausted jobs to `dead_letter`, and appends privacy-safe evidence to `@vajra/ledger`.
3. **Public SDK & Middleware (`@vajra/sdk`):**
   - Zero-secret, Zod-validated client covering chat, providers, requests, decisions, audit events, ledger verify/events, and deletion jobs, plus fail-closed Express 5 middleware.

## Honest Limitations

- External LLM provider-side deletion is explicitly reported as `not_supported_by_provider` unless a vendor exposes a verified erasure API.
- `k6` load testing and live Toxiproxy chaos runs are provided as scripts/runbooks; neither `k6` nor Toxiproxy was executed in this local verification pass.
- Frontend dashboard (`apps/web`) is intentionally paused pending architecture & tooling discussion.
