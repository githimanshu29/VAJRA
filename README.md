# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers. It is structured as a **modular monolith** (plus a separate worker process in later phases), not microservices.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project.

> **Current status:** **Phase 3 complete and verified locally** (package version `0.1.0`; Phase 1 tag `v0.2.0-sentinel`, Phase 2 ready `v0.3.0-warden`, Phase 3 ready `v0.4.0-lexicon`). Sentinel, Argon2id auth, hardened PostgreSQL/`pgvector` `FORCE RLS` grants (migrations `000–007`), OpenAPI `3.1.0`, `@vajra/pii-engine` (`v0.1.1`), `@vajra/vault`, Phase 2 deterministic Warden (`phase2PolicyEngine` + Output DLP), `@vajra/lexicon` (privacy-gated policy ingestion + hybrid RRF + citation verification), ShieldBench (`EC-0001`–`EC-0004`), StrykerJS mutation testing, and Testcontainers integration suites are verified.

## Subsystems

| Codename                                 | Responsibility                                                        | Authority                          |
| ---------------------------------------- | --------------------------------------------------------------------- | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, auth/limits, validation, persistence, proxy        | Accept/reject API requests         |
| **Auth** (`packages/auth`)               | Opaque Argon2id API keys, dummy-hash timing guard, opt-in cache, HMAC | Verifies caller & tenant identity  |
| **Database** (`packages/database`)       | Drizzle schema, migrations `000–007`, `FORCE RLS`, repositories       | Enforces tenant isolation in DB    |
| **PII Engine** (`packages/pii-engine`)   | Offset-mapped views & 8 structured Indian PII detectors (`v0.1.1`)    | Privacy-safe findings (no raw PII) |
| **Warden** (`packages/warden`)           | Phase 2 deterministic rules, Output DLP & monotonic decision lattice  | Final security authority           |
| **Vault** (`packages/vault`)             | Masking, opaque tokenization & AES-256-GCM envelope encryption        | Applies approved transformations   |
| **Lexicon** (`packages/lexicon`)         | Versioned policy RAG (FTS + pgvector hybrid RRF + citation checks)    | Authorized evidence only           |
| **Cortex** _(Phase 4)_                   | LangGraph.js orchestration and specialist agents                      | Recommendations; tighten only      |
| **RedForge** _(Phase 5)_                 | Isolated offline adversarial runner                                   | Tests isolated environments only   |
| **Ledger** _(Phase 6)_                   | Append-only, hash-linked audit history                                | Records security-relevant evidence |
| **ShieldBench** (`packages/shieldbench`) | Datasets, Eval Cards, ablations, CI gates                             | Measures system behavior           |

## Core Security Invariant

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents may tighten a security decision; they must **never** relax a deterministic Warden decision. Invalid policy decisions, missing authentication, persistence failures across any decision branch, `tokenize` mode without a configured `VaultService`, and outbound Verhoeff-valid Aadhaar leaks **fail closed**.

## Prerequisites

- Node.js `>=22.13.0` (LTS recommended)
- npm `>=10.0.0` (uses **npm workspaces** — not pnpm)
- Docker Desktop _(required for `npm run test:integration` and optional local `infra/compose/docker-compose.yml`)_

## Verification Commands

```bash
npm install
npm run shield:daily          # format:check, lint, typecheck, build, test:unit, test:property, eval:smoke (EC-0001 & EC-0002)
npm run eval:pii              # Per-entity PII benchmark on 520-case synthetic corpus with frozen held-out split (EC-0003)
npm run test:mutation         # StrykerJS mutation tests on critical Warden, Vault redaction, and overlap modules
npm run test:integration      # Testcontainers PostgreSQL + pgvector: RLS, auth, Sentinel E2E, and authenticated EC-0001
npm run openapi:generate      # Regenerates docs/api/openapi.json from Zod 4 schemas
npm run db:bootstrap          # Role-separated, checksum-verified SQL bootstrap/migration runner (000-007)
```

Bootstrapping a fresh PostgreSQL / Neon database (role separation strictly enforced):

```powershell
# ADMIN_DATABASE_URL runs 000/001/003/005 (extensions, roles, auth_lookup function ownership)
# MIGRATION_DATABASE_URL runs 002/004/006 as non-superuser migration_owner
$env:ADMIN_DATABASE_URL="postgresql://postgres:<password>@localhost:5432/vajra"
$env:MIGRATION_DATABASE_URL="postgresql://migration_owner:<password>@localhost:5432/vajra"
npm run db:bootstrap
```

## Database Runtime Privileges (`app_runtime` after migration `006`)

- `tenants`, `tenant_members`, `applications`, `api_keys`, `consent_records`: **`SELECT` only** (scoped by `FORCE RLS`).
- `processing_requests`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, route, http_status, completed_at)` only** (immutable tenant/key/idempotency/hash/model columns cannot be altered).
- `security_decisions`, `audit_events`: append-only **`SELECT`, `INSERT` only**.
- `vajra_schema_migrations`: inaccessible to `app_runtime`.
- Pre-auth API-key lookup runs exclusively through `public.vajra_auth_lookup_api_key(text)` owned by `auth_lookup` (`NOLOGIN`, `NOBYPASSRLS`, column-level `SELECT` on 3 tables).

## Current Endpoints (`@vajra/api` — see [openapi.json](docs/api/openapi.json))

- `GET /health/live` — unauthenticated liveness probe
- `GET /health/ready` — unauthenticated readiness probe (`503` if any check fails)
- `POST /v1/chat/completions` — OpenAI-compatible strict subset (scope: `chat:complete`, non-streaming only, caller `metadata` stripped before provider egress; matching `Idempotency-Key` + canonical request hash returns `200` **status replay** metadata, mismatch returns `409`; oversized bodies return `413`)
- `GET /v1/requests/:id` — tenant-scoped processing request metadata (scope: `requests:read`)
- `GET /v1/decisions/:id` — tenant-scoped security decision metadata (scope: `decisions:read`)
- `GET /v1/audit-events` — keyset-paginated tenant-scoped audit metadata (scope: `audit:read`)

## Eval Cards & Benchmarks

- `npm run eval:smoke` runs **`EC-0001`** (`seam_unauthenticated` no-egress invariants) and **`EC-0002`** (inbound PII masking, Aadhaar block, obfuscation escalation, Output DLP).
- `npm run test:integration` runs **`EC-0001`** in **`authenticated_postgres`** mode (real `@node-rs/argon2` keys, `app_runtime` with migration `006` grants, real `FORCE RLS` persistence, zero `allowUnauthenticatedForTests`).
- `npm run eval:pii` runs **`EC-0003`** across 520 synthetic cases (`310` dev / `210` frozen held-out, SHA-256 locked). See [phase2-pii-baseline.md](docs/benchmark-reports/phase2-pii-baseline.md) for per-entity precision/recall/F1 and StrykerJS mutation scores (`92.17%` across 4 critical modules).
- `npm run test:integration` also runs **`EC-0004`** (`packages/shieldbench/tests/ec-0004.integration.test.ts`), measuring 5 Lexicon retrieval arms on real PostgreSQL + `pgvector`. See [phase3-lexicon-ablation.md](docs/benchmark-reports/phase3-lexicon-ablation.md).

## Known Limitations

- `@vajra/pii-engine` (`v0.1.1`) covers 8 structured deterministic Indian PII detectors + 4 offset-mapped views; free-text names/addresses (especially Hinglish) and space-separated PAN (`ABCPZ 1234 K`) are not yet covered.
- `@vajra/lexicon` uses `vajra-local-hash@1.0.0` (deterministic lexical feature-hash baseline, `384` dims) and exact `pgvector` search; neural embeddings, cross-encoder reranking, and HNSW indexing are not yet integrated.
- `EC-0003` uses deterministic synthetic templates (correlated, not independent real-world user trials); do not apply the Rule of Three (`3/N`) or treat synthetic `1.0000` F1 as real-world recall.
- `packages/pii-engine/src/validators.ts` is excluded from default `npm run test:mutation` (170 static Verhoeff table mutants + loop-bound timeouts); covered by deterministic vector and `fast-check` tests instead.
- `apps/api/src/server.ts` defaults to `redactionMode: 'mask'`; `InMemoryTokenMappingStore` and `createLocalEnvKms` are dev/test adapters pending production KMS and encrypted persistent mapping storage.
- No Cortex agents (Phase 4), RedForge (Phase 5), Ledger hash-chaining / OpenTelemetry / Sentry (Phase 6), or deletion saga / dashboard / SDK (Phase 7).
- Rate limiting (`IP`, `tenant`, `API key`), concurrency cap, in-memory HMAC nonce store, and optional `AUTH_CACHE_TTL_MS` verified-key cache (default `0`, instant revocation) are per-instance. Set `TRUST_PROXY` explicitly behind a reverse proxy.
- `reapStuckRequests()` is exposed on `SentinelRepository` for recovering stale `processing` requests per tenant; automated background scheduling waits for `pg-boss` / `apps/worker`.
- No external LLM provider adapter is configured in `apps/api/src/server.ts`; outbound calls fail closed.
