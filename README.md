# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers. It is structured as a **modular monolith** (plus a separate worker process in later phases), not microservices.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project.

> **Current status:** **Phase 3.3 complete and verified locally** (package version `0.1.0`; Phase 1 tag `v0.2.0-sentinel`, Phase 2 ready `v0.3.0-warden`, Phase 3 ready `v0.4.0-lexicon`, hardened through Phases 3.1–3.3). Sentinel, Argon2id auth, hardened PostgreSQL/`pgvector` `FORCE RLS` grants (migrations `000–010`), registered application purposes, keyed `data_principal_ref` pseudonyms, OpenAPI `3.1.0`, `@vajra/pii-engine` (`v0.3.0`), `@vajra/vault`, Phase 2 deterministic Warden (`phase2PolicyEngine` + Output DLP parity + mandatory egress re-scan), `@vajra/lexicon` (privacy-gated policy ingestion + hybrid RRF + citation verification), ShieldBench (`EC-0001`–`EC-0005` + baseline regression gates), [ADR-0006](docs/adr/0006-signed-approval-resume-protocol.md), StrykerJS nightly mutation CI, and Testcontainers integration suites are in place.

## Subsystems

| Codename                                 | Responsibility                                                               | Authority                          |
| ---------------------------------------- | ---------------------------------------------------------------------------- | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, auth/limits, purpose enforcement, egress re-scan, proxy   | Accept/reject API requests         |
| **Auth** (`packages/auth`)               | Opaque Argon2id API keys, dummy-hash timing guard, opt-in cache, HMAC        | Verifies caller & tenant identity  |
| **Database** (`packages/database`)       | Drizzle schema, migrations `000–010`, `FORCE RLS`, repositories              | Enforces tenant isolation in DB    |
| **PII Engine** (`packages/pii-engine`)   | 4 offset-mapped views, 8 Indian detectors (`v0.3.0`), cross-msg same-role    | Privacy-safe findings (no raw PII) |
| **Warden** (`packages/warden`)           | Confidence-tiered rules, Output DLP parity & monotonic decision lattice      | Final security authority           |
| **Vault** (`packages/vault`)             | Masking, opaque tokenization & AES-256-GCM envelope encryption               | Applies approved transformations   |
| **Lexicon** (`packages/lexicon`)         | Versioned policy RAG (FTS + pgvector hybrid RRF + citation checks)           | Authorized evidence only           |
| **Cortex** _(Phase 4)_                   | LangGraph.js orchestration, specialist agents & ADR-0006 approval resume     | Recommendations; tighten only      |
| **RedForge** _(Phase 5)_                 | Isolated offline adversarial runner                                          | Tests isolated environments only   |
| **Ledger** _(Phase 6)_                   | Append-only, hash-linked audit history                                       | Records security-relevant evidence |
| **ShieldBench** (`packages/shieldbench`) | Datasets (`v1`/`v2`), Eval Cards (`EC-0001`–`EC-0005`), baselines & CI gates | Measures system behavior           |

## Core Security Invariant

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents may tighten a security decision; they must **never** relax a deterministic Warden decision. Invalid policy decisions, missing authentication, unregistered processing purposes, missing `PRINCIPAL_REF_SECRET` when `metadata.dataPrincipalRef` is sent, persistence failures across any decision branch, `tokenize` mode without a configured `VaultService`, residual actionable/obfuscated findings on the **mandatory egress re-scan** (both `ALLOW_UNMODIFIED` and `ALLOW_REDACTED`), and outbound Verhoeff-valid Aadhaar or obfuscated-finding leaks **fail closed**.

## Prerequisites

- Node.js `>=22.13.0` (LTS recommended)
- npm `>=10.0.0` (uses **npm workspaces** — not pnpm)
- Docker Desktop _(required for `npm run test:integration`, `npm run eval:lexicon`, and optional local `infra/compose/docker-compose.yml`)_

## Verification Commands

```bash
npm install
npm run shield:daily          # format:check, lint, typecheck, build, test:unit, test:property, eval:smoke (EC-0001, EC-0002 + security baseline)
npm run eval:pii              # PII benchmark on v1 (520 cases) + v2 (121 cases) enforced against baselines/pii-v2-baseline.json
npm run eval:lexicon          # Testcontainers pgvector Lexicon 5-arm ablation enforced against baselines/lexicon-baseline.json
npm run test:mutation         # StrykerJS mutation tests on critical Warden, Vault redaction, and overlap modules (nightly CI workflow)
npm run test:integration      # Testcontainers PostgreSQL + pgvector: RLS, auth, Sentinel E2E, authenticated EC-0001, Lexicon & EC-0004
npm run openapi:generate      # Regenerates docs/api/openapi.json from Zod 4 schemas (run npm run build first)
npm run db:bootstrap          # Role-separated, checksum-verified SQL bootstrap/migration runner (000-010)
```

Bootstrapping a fresh PostgreSQL / Neon database (role separation strictly enforced):

```powershell
# ADMIN_DATABASE_URL runs 000/001/003/005/010 (extensions, roles, auth_lookup function ownership)
# MIGRATION_DATABASE_URL runs 002/004/006/007/008/009 as non-superuser migration_owner
$env:ADMIN_DATABASE_URL="postgresql://postgres:<password>@localhost:5432/vajra"
$env:MIGRATION_DATABASE_URL="postgresql://migration_owner:<password>@localhost:5432/vajra"
npm run db:bootstrap
```

### Notable Governance Environment Variables

- `PRINCIPAL_REF_SECRET` (optional, `>=32` bytes): derives tenant-scoped HMAC-SHA256 `dp_v1_<64hex>` `data_principal_ref` pseudonyms from `metadata.dataPrincipalRef` (stripped before provider egress). Requests supplying `metadata.dataPrincipalRef` fail closed (`503 principal_ref_unavailable`) if unset.
- `AUTH_CACHE_TTL_MS` (default `0`): opt-in short-TTL verified API-key cache (`0` = instant revocation).
- `TRUST_PROXY` (default `false`): configure explicitly behind reverse proxies.

## Database Runtime Privileges (`app_runtime` after migrations `000–010`)

- `tenants`, `tenant_members`, `applications` (incl. `allowed_purposes`), `api_keys`, `consent_records`, and all 4 Lexicon tables: **`SELECT` only** (scoped by `FORCE RLS`).
- `processing_requests`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, route, http_status, completed_at)` only** (immutable tenant/key/idempotency/hash/`data_principal_ref`/model columns cannot be altered).
- `security_decisions`, `audit_events`: append-only **`SELECT`, `INSERT` only**.
- `vajra_schema_migrations`: inaccessible to `app_runtime`.
- Pre-auth API-key lookup runs exclusively through `public.vajra_auth_lookup_api_key(text)` (`v3`, returning `allowed_purposes`) owned by `auth_lookup` (`NOLOGIN`, `NOBYPASSRLS`, column-level `SELECT` on 3 tables).

## Current Endpoints (`@vajra/api` — see [openapi.json](docs/api/openapi.json))

- `GET /health/live` — unauthenticated liveness probe
- `GET /health/ready` — unauthenticated readiness probe (`503` if any check fails)
- `POST /v1/chat/completions` — OpenAI-compatible strict subset (scope: `chat:complete`, non-streaming only, caller `metadata` stripped before provider egress; unregistered `metadata.purpose` returns `403 unregistered_purpose`; matching `Idempotency-Key` + canonical request hash returns `200` **status replay** metadata, mismatch returns `409`; oversized bodies return `413`; mandatory egress re-scan runs before every provider call)
- `GET /v1/requests/:id` — tenant-scoped processing request metadata (scope: `requests:read`)
- `GET /v1/decisions/:id` — tenant-scoped security decision metadata (scope: `decisions:read`)
- `GET /v1/audit-events` — keyset-paginated tenant-scoped audit metadata (scope: `audit:read`)

## Eval Cards, Baselines & Benchmarks

- `docs/benchmark-reports/baselines/` holds version-controlled regression gates (`pii-v2-baseline.json`, `lexicon-baseline.json`, `security-baseline.json`). Never silently overwrite accepted baselines; see [baselines/README.md](docs/benchmark-reports/baselines/README.md).
- `npm run eval:smoke` runs **`EC-0001`** (`seam_unauthenticated` no-egress invariants) and **`EC-0002`** (inbound PII masking, Aadhaar block, obfuscation escalation, Output DLP parity), validated against `security-baseline.json`.
- `npm run test:integration` runs **`EC-0001`** in **`authenticated_postgres`** mode (real `@node-rs/argon2` keys, `app_runtime` grants, `FORCE RLS`, zero `allowUnauthenticatedForTests`).
- `npm run eval:pii` runs **`EC-0003`** (`pii-corpus-v1`, 520 cases: `310` dev / `210` frozen held-out) and **`EC-0005`** (`pii-corpus-v2`, 121 cases: `67` dev / `54` frozen held-out), validated against `pii-v2-baseline.json`. See [phase2-pii-baseline.md](docs/benchmark-reports/phase2-pii-baseline.md) (historical `v0.1.1` baseline + `92.17%` StrykerJS mutation report) and [EC-0005](docs/eval-cards/EC-0005-phase3-1-pii-v2-hardening.md) (`v0.3.0`).
- `npm run eval:lexicon` and `npm run test:integration` (**`EC-0004`**) measure 5 Lexicon retrieval arms on PostgreSQL + `pgvector`, validated against `lexicon-baseline.json`. See [phase3-lexicon-ablation.md](docs/benchmark-reports/phase3-lexicon-ablation.md).
- `.github/workflows/nightly-mutation.yml` runs `npm run test:mutation` daily at `02:00 UTC` (and on manual dispatch), uploading `reports/mutation/mutation.json`.

## Known Limitations

- `@vajra/pii-engine` (`v0.3.0`) covers 8 structured deterministic Indian PII detectors, benign-vs-evasion normalization, confidence tiers (`confirmed`/`probable`/`possible` — **format/checksum validation is not identity verification**), bounded spaced `IN_PAN`/`IN_GSTIN`/`IN_IFSC`, and adjacent **same-role** cross-message detection (capped at `64` UTF-16 code units per side, pairs only). Free-text names and addresses (English or Hinglish) are not yet covered.
- Frozen held-out label flaw disclosed honestly: `PII-V2-SHNG-H04` (`'Node pool 98765 43210 scaled.'`) in `pii-corpus-v2.ts` literally contains a valid Indian mobile number (`IN_PHONE:valid:confirmed`), yielding `53/54` exact match; it remains unmutated until a future `pii-corpus-v3` dataset.
- The mandatory egress re-scan catches redaction/transformer defects and policy bypasses, **not** identifiers missed by `@vajra/pii-engine` on both passes.
- `metadata.purpose` omission remains permitted (`purpose: null`); `applications.allowed_purposes` defaults to `'{}'::text[]` (fail-closed for any supplied purpose), and no admin API exists yet to manage purposes. The SQL `CHECK` constraint forbids `NULL` and `''`, while Zod enforces `max(128)` (whitespace-only entries are not blocked in SQL).
- [ADR-0006](docs/adr/0006-signed-approval-resume-protocol.md) specifies the signed one-time approval-resume protocol (no encrypted payload escrow in v1), but **no resume endpoint exists until Phase 4**. Before Phase 4 binds tokens to `computeRequestFingerprint`, replace `localeCompare` sorting with locale-independent canonical sorting (`sha256-canon-v1`).
- `@vajra/lexicon` uses `vajra-local-hash@1.0.0` (deterministic lexical feature-hash baseline, `384` dims) and exact `pgvector` search; neural embeddings, cross-encoder reranking, and HNSW indexing are not yet integrated.
- Synthetic corpora (`v1`, `v2`, `lexicon-corpus-v1`) share the same engineering author and are correlated — do not apply the Rule of Three (`3/N`) or treat synthetic scores as real-world DPDP recall.
- `packages/pii-engine/src/validators.ts` is excluded from default `npm run test:mutation` (170 static Verhoeff table mutants + loop-bound timeouts); covered by deterministic vector and `fast-check` tests instead.
- `apps/api/src/server.ts` defaults to `redactionMode: 'mask'`; `InMemoryTokenMappingStore` and `createLocalEnvKms` are dev/test adapters pending production KMS and encrypted persistent mapping storage.
- No Cortex agents (Phase 4), RedForge (Phase 5), Ledger hash-chaining / OpenTelemetry / Sentry (Phase 6), or deletion saga / dashboard / SDK (Phase 7).
- Rate limiting (`IP`, `tenant`, `API key`), concurrency cap, in-memory HMAC nonce store, and optional `AUTH_CACHE_TTL_MS` verified-key cache are per-instance.
- `reapStuckRequests()` is exposed on `SentinelRepository`; automated background scheduling waits for `pg-boss` / `apps/worker`.
- No external LLM provider adapter is configured in `apps/api/src/server.ts`; outbound calls fail closed.
