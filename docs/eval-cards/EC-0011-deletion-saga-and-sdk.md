# Eval Card `EC-0011`: Deletion Saga Idempotency, Outbox & SDK

- **Eval Card ID:** `EC-0011`
- **Status:** `Verified` _(Phase 7 Backend, `2026-12-22`)_
- **Scope:** `@vajra/worker`, `@vajra/sdk`, `@vajra/api`, Testcontainers PostgreSQL `000–016`, `pg-boss@12.43.0`

## Properties Tested

1. Idempotent `POST /v1/deletion-requests` (`202` created, `200` replay, `409` principal mismatch on same key).
2. Partial step failure (`delete_token_mappings`) transitions job to `partial`, retry resumes without repeating completed steps, replay of `completed` job is a strict no-op, and exhausted `maxAttempts` transitions to `dead_letter`.
3. Hard DB CHECK rejects `provider_deletion_claimed = true` (`23514`).
4. Cross-tenant `FORCE RLS` isolates Tenant B from Tenant A deletion jobs, requests, and consents; `app_runtime` denied `UPDATE step_results` / `DELETE` (`42501`).
5. Transactional outbox drains into real `pg-boss` v12 queues with `deadLetter` queue creation and `singletonKey` deduplication.
6. `@vajra/sdk` client + Express 5 middleware pass live Supertest HTTP tests and fail closed (`403`) on unauthorized provider selection.

## Test Suites

- `apps/worker/tests/deletion-saga.test.ts`
- `apps/worker/tests/deletion.integration.test.ts` (Testcontainers `pgvector:0.8.7-pg17`)
- `packages/sdk/tests/sdk.test.ts`

## Known Limitations

- Live `k6` soak metrics and live Toxiproxy proxy faults were not executed in this turn (templates provided in `tests/load/sentinel-k6.js` and `tests/chaos/toxiproxy-scenarios.md`).
- Persistent encrypted Vault token mapping store and external KMS remain deployment follow-ups.
