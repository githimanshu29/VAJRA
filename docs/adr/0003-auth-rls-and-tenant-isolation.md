# ADR-0003: Argon2id API Keys, FORCE RLS, and OpenAPI 3.1 Contract

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 1 (`v0.2.0-sentinel`)

## Context

Phase 1 introduces multi-tenant persistence, authentication, rate/concurrency limits, audit metadata persistence, tenant-scoped read routes, and an OpenAPI 3.1 API contract. Two core security requirements drive the design:

1. Tenant identity must come strictly from verified credentials — never client-supplied request fields or session-level database settings that can leak across pooled connections.
2. Every tenant-owned table must enforce PostgreSQL Row Level Security under a non-owner runtime role with `NOBYPASSRLS`, including during the pre-authentication API-key lookup step where `app.tenant_id` is not yet known.

## Decision

1. **Authentication (`@vajra/auth`):**
   - Use opaque API keys formatted `vajra_<16-hex-prefix>_<43-char-256bit-secret>`, hashed with **Argon2id** via `@node-rs/argon2` (prebuilt N-API binaries; no `node-gyp`).
   - Enforce OWASP minimum Argon2id parameter floors (`memoryCost >= 19456` KiB, `timeCost >= 2`, `parallelism >= 1`, `outputLen >= 32`) and verify the `$argon2id$` digest prefix fail-closed at runtime (avoiding `@node-rs/argon2`'s ambient `const enum` under `verbatimModuleSyntax`).
   - Reject malformed/unknown prefixes before Argon2id runs. Verify the Argon2id secret **before** checking key/tenant/application status so unauthenticated callers cannot enumerate revoked keys or suspended tenants.
   - Return a single generic `401 invalid_api_key` response for all credential failures.
   - Provide optional HMAC-SHA256 canonical request signing (`timestamp` skew + `timingSafeEqual` + nonce claim strictly after signature/timestamp pass).
   - Keep `@vajra/auth` framework-agnostic inside the modular monolith (not a separate microservice).
   - Human dashboard logins (OIDC/sessions/short-lived JWT) remain deferred to Phase 7.

2. **Database Roles & Row Level Security (`@vajra/database`):**
   - Separate `migration_owner`, `app_runtime`, `worker_runtime`, `checkpoint_runtime`, and `auth_lookup` roles (`NOLOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`; zero hard-coded passwords in SQL).
   - Enable **and** `FORCE ROW LEVEL SECURITY` on all 8 Phase 1 tables (`tenants`, `tenant_members`, `applications`, `api_keys`, `consent_records`, `processing_requests`, `security_decisions`, `audit_events`).
   - Bind tenant context strictly per transaction via `withTenantTransaction` (`SELECT set_config('app.tenant_id', $1, true)`). On rollback failure, destroy the pool client (`client.release(true)`).
   - Solve the pre-auth `FORCE RLS` lookup catch-22 without `BYPASSRLS`: `public.vajra_auth_lookup_api_key(text)` is `SECURITY DEFINER` (`SET search_path = pg_catalog, public`, `LIMIT 1`), owned by `auth_lookup` (column-level `SELECT` only on `tenants`, `applications`, `api_keys`). `app_runtime` gets `EXECUTE` only and cannot `SET ROLE auth_lookup`.
   - Enforce composite cross-tenant foreign keys, a PostgreSQL monotonic decision `CHECK` constraint (`final_decision >= base_decision`), and append-only `SELECT`/`INSERT` privileges for `app_runtime` on `audit_events` and `security_decisions`.

3. **Sentinel Enforcement & OpenAPI 3.1 (`@vajra/api`):**
   - Fail closed by default when `auth` is unconfigured (`allowUnauthenticatedForTests: true` throws when `NODE_ENV === 'production'`).
   - Persist `processing_requests`, `security_decisions`, and `audit_events` **before** invoking any downstream provider (`503`, 0 outbound calls if persistence fails).
   - Apply per-instance `express-rate-limit` (`draft-8` headers) and bounded concurrency limits on `/v1/*` only, leaving `/health/live` and `/health/ready` unthrottled.
   - Generate OpenAPI `3.1.0` (`docs/api/openapi.json`) directly from `@vajra/shared-types` Zod 4 schemas via native `z.toJSONSchema(..., { target: 'draft-2020-12' })`, with a contract test preventing drift.

## Consequences

- **Positive:** Eliminates cross-tenant leakage at both the API and database layers; zero `BYPASSRLS` exceptions; single source of truth for validation and OpenAPI 3.1 schemas; full Testcontainers RLS and end-to-end tests run locally and in CI.
- **Trade-offs:** Argon2id adds intentional CPU/latency per authenticated request (mitigated by prefix-first rejection and rate limiting; measure under k6 in Phase 7 before adding any short-TTL verification cache). Rate/concurrency limits and in-memory HMAC nonce store are per-instance until multi-replica deployment.
- **Follow-up:** Phase 2 adds original-preserving PII detection, Vault redaction/tokenization, and full deterministic Warden rules. Phase 6 adds hash-linked Ledger anchoring to `audit_events`.
