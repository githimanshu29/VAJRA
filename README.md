# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers. It is structured as a **modular monolith** (plus a separate worker process in later phases), not microservices.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project.

> **Current status:** **Phase 4.1 hardening complete and verified locally** (package version `0.1.0`; Phase 1 `v0.2.0-sentinel`, Phase 2 `v0.3.0-warden`, Phase 3 `v0.4.0-lexicon`, Phase 4 `v0.5.0-cortex`, Phase 4.1 hardening). Sentinel, Argon2id + Ed25519 approval tokens, hardened PostgreSQL/`pgvector` `FORCE RLS` (migrations `000–013`), isolated `langgraph_checkpoint` schema, registered application purposes, keyed `data_principal_ref` pseudonyms, OpenAPI `3.1.0`, `@vajra/pii-engine` (`v0.4.0` — native Devanagari exemption, per-finding `ObfuscationSignals`, fast-path + bucketed overlap + bounded `PiiInspectionPool` + `MAX_INSPECTION_CHARS` `413`), `@vajra/vault`, deterministic Warden (Output DLP parity + mandatory egress re-scan), `@vajra/lexicon` (hybrid RRF + citation checks), `@vajra/cortex` (deterministic + OpenAI-compatible live adapter + synthetic cassettes + calibrated risk + 3-class failure policy + unified reservation-first budget tracker + UUID-safe PII-scrubbed tracing), ShieldBench (`EC-0001`–`EC-0008` + `pii-corpus-v1/v2/v3` + `risk-calibration-v1` + 3-arm Cortex comparison), expanded `9`-module StrykerJS config (`security-baseline-v2.json`), and Testcontainers suites are implemented.

## Subsystems

| Codename                                 | Responsibility                                                               | Authority                          |
| ---------------------------------------- | ---------------------------------------------------------------------------- | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, auth/limits, purposes, approvals, egress re-scan, proxy   | Accept/reject API requests         |
| **Auth** (`packages/auth`)               | Opaque Argon2id API keys, Ed25519 approval tokens (`kid`), cache, HMAC       | Verifies caller, tenant & grants   |
| **Database** (`packages/database`)       | Drizzle schema, migrations `000–013`, `FORCE RLS`, repositories              | Enforces tenant isolation in DB    |
| **PII Engine** (`packages/pii-engine`)   | 4 offset-mapped views, 8 Indian detectors (`v0.3.0`), cross-msg same-role    | Privacy-safe findings (no raw PII) |
| **Warden** (`packages/warden`)           | Confidence-tiered rules, Output DLP parity & monotonic decision lattice      | Final security authority           |
| **Vault** (`packages/vault`)             | Masking, opaque tokenization & AES-256-GCM envelope encryption               | Applies approved transformations   |
| **Lexicon** (`packages/lexicon`)         | Versioned policy RAG (FTS + pgvector hybrid RRF + citation checks)           | Authorized evidence only           |
| **Cortex** (`packages/cortex`)           | LangGraph.js 4-agent workflow, Tool Gateway, isolated checkpoints, tracing   | Recommendations; tighten only      |
| **RedForge** (`packages/redforge`)       | Isolated offline adversarial runner (`v0.6.0-redforge`, `EC-0009`)           | Tests isolated environments only   |
| **Ledger** _(Phase 6)_                   | Append-only, hash-linked audit history                                       | Records security-relevant evidence |
| **ShieldBench** (`packages/shieldbench`) | Datasets (`v1`/`v2`), Eval Cards (`EC-0001`–`EC-0006`), baselines & CI gates | Measures system behavior           |

## Core Security Invariant

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents may tighten a security decision; they must **never** relax a deterministic Warden decision. Invalid policy decisions, missing authentication, unregistered processing purposes, missing `PRINCIPAL_REF_SECRET` when `metadata.dataPrincipalRef` is sent, persistence failures across any decision branch, `tokenize` mode without a configured `VaultService`, invalid/forged Cortex outputs, residual actionable/obfuscated findings on the **mandatory egress re-scan** (both `ALLOW_UNMODIFIED` and `ALLOW_REDACTED`), and outbound Verhoeff-valid Aadhaar or obfuscated-finding leaks **fail closed**.

## Prerequisites

- Node.js `>=22.13.0` (LTS recommended)
- npm `>=10.0.0` (uses **npm workspaces** — not pnpm)
- Docker Desktop _(required for `npm run test:integration`, `npm run eval:lexicon`, and optional local `infra/compose/docker-compose.yml`)_

## Verification Commands

```bash
npm install
npm run shield:daily          # format:check, lint, typecheck, build, test:unit, test:property, eval:smoke (EC-0001, EC-0002 + security baseline)
npm run eval:pii              # PII benchmark on v1 (520) + v2 (121) + v3 (22 benign/suspicious Devanagari & obf)
npm run eval:pii:perf         # Inspection p50/p95/p99 + concurrent event-loop delay benchmark & regression gates
npm run eval:lexicon          # Testcontainers pgvector Lexicon 5-arm ablation enforced against baselines/lexicon-baseline.json
npm run eval:cortex           # EC-0006 Cortex monotonic authority, trace scrub, fault trials & paired ablation
npm run eval:cortex:deterministic # 3-arm (deterministic vs single-agent vs 4-agent) offline evaluation
npm run eval:cortex:replay    # 3-arm offline replay against scrubbed synthetic fixture cassette
npm run eval:cortex:live      # Opt-in live LLM 3-arm run (requires CORTEX_LLM_API_KEY + CORTEX_LLM_MODEL)
npm run eval:cortex:compare   # Alias for 3-arm paired comparison (offline deterministic baseline)
npm run redforge:smoke        # Isolated offline Phase 5 RedForge suite (EC-0009, 24 cases, enforced against redforge-baseline.json)
npm run test:mutation         # StrykerJS across 9 critical modules (ignoreStatic: true, nightly CI 60m timeout)
npm run test:integration      # Testcontainers PostgreSQL + pgvector: RLS, auth, Sentinel, approvals, checkpoints, Lexicon & EC-0004
npm run openapi:generate      # Regenerates docs/api/openapi.json from Zod 4 schemas (run npm run build first)
npm run db:bootstrap          # Role-separated, checksum-verified SQL bootstrap/migration runner (000-013)
```

Bootstrapping a fresh PostgreSQL / Neon database (role separation strictly enforced):

```powershell
# ADMIN_DATABASE_URL runs 000/001/003/005/010/012 (extensions, roles, auth_lookup ownership, langgraph_checkpoint schema)
# MIGRATION_DATABASE_URL runs 002/004/006/007/008/009/011/013 as non-superuser migration_owner
$env:ADMIN_DATABASE_URL="postgresql://postgres:<password>@localhost:5432/vajra"
$env:MIGRATION_DATABASE_URL="postgresql://migration_owner:<password>@localhost:5432/vajra"
npm run db:bootstrap
```

### Notable Governance Environment Variables

- `PRINCIPAL_REF_SECRET` (optional, `>=32` bytes): derives tenant-scoped HMAC-SHA256 `dp_v1_<64hex>` `data_principal_ref` pseudonyms from `metadata.dataPrincipalRef` (stripped before provider egress). Requests supplying `metadata.dataPrincipalRef` fail closed (`503 principal_ref_unavailable`) if unset.
- `AUTH_CACHE_TTL_MS` (default `0`): opt-in short-TTL verified API-key cache (`0` = instant revocation).
- `TRUST_PROXY` (default `false`): configure explicitly behind reverse proxies.

## Database Runtime Privileges (`app_runtime` & `checkpoint_runtime` after migrations `000–013`)

- `tenants`, `tenant_members`, `applications` (incl. `allowed_purposes`), `api_keys`, `consent_records`, and all 4 Lexicon tables: **`SELECT` only** for `app_runtime` (scoped by `FORCE RLS`).
- `processing_requests`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, route, http_status, completed_at)` only**.
- `cortex_threads`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, updated_at, expires_at)` only**; internal LangGraph tables live in `langgraph_checkpoint` owned outside `app_runtime` (DML-only `checkpoint_runtime` after `setupCortexCheckpointTables()`).
- `approval_grants`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (state, consumed_at, consumed_by_request_id)` only** (bindings and `nonce_hash` are immutable).
- `security_decisions`, `audit_events`: append-only **`SELECT`, `INSERT` only**.
- `vajra_schema_migrations`: inaccessible to `app_runtime`.
- Pre-auth API-key lookup runs exclusively through `public.vajra_auth_lookup_api_key(text)` (`v3`, returning `allowed_purposes`) owned by `auth_lookup` (`NOLOGIN`, `NOBYPASSRLS`).

## Current Endpoints (`@vajra/api` — see [openapi.json](docs/api/openapi.json))

- `GET /health/live` — unauthenticated liveness probe
- `GET /health/ready` — unauthenticated readiness probe (`503` if any check fails)
- `POST /v1/chat/completions` — OpenAI-compatible strict subset (scope: `chat:complete`, non-streaming only, caller `metadata` stripped before provider egress; unregistered `metadata.purpose` returns `403 unregistered_purpose`; matching `Idempotency-Key` + `sha256-canon-v1` hash returns `200` **status replay** metadata, mismatch returns `409`; optional `X-VAJRA-Approval-Token` single-use Ed25519 approval resume per [ADR-0006](docs/adr/0006-signed-approval-resume-protocol.md); oversized bodies return `413`; mandatory egress re-scan runs before every provider call)
- `GET /v1/approvals/:requestId/preview` — privacy-safe pending approval metadata preview (scope: `approvals:read`, zero raw prompts/PII)
- `POST /v1/approvals/:requestId/decide` — approve (mint single-use Ed25519 token) or reject pending review requests (scope: `approvals:decide`; `BLOCK` returns `409 decision_not_approvable`)
- `GET /v1/requests/:id` — tenant-scoped processing request metadata (scope: `requests:read`)
- `GET /v1/decisions/:id` — tenant-scoped security decision metadata (scope: `decisions:read`)
- `GET /v1/audit-events` — keyset-paginated tenant-scoped audit metadata (scope: `audit:read`)

## Eval Cards, Baselines & Benchmarks

- `docs/benchmark-reports/baselines/` holds version-controlled regression gates (`pii-v2-baseline.json`, `pii-v3-baseline.json`, `lexicon-baseline.json`, `security-baseline.json`, `security-baseline-v2.json`, `redforge-baseline.json`). Never silently overwrite accepted baselines; see [baselines/README.md](docs/benchmark-reports/baselines/README.md).
- `npm run redforge:smoke` runs **`EC-0009`** (`24` offline synthetic attack cases across 8 OWASP/STRIDE classes), enforced against `redforge-baseline.json`. See [ADR-0008](docs/adr/0008-redforge-isolated-adversarial-runner.md) and [phase5-redforge-v1.md](docs/benchmark-reports/redforge/phase5-redforge-v1.md).
- `npm run eval:smoke` runs **`EC-0001`** and **`EC-0002`**, validated against `security-baseline.json`.
- `npm run test:integration` runs **`EC-0001`** (`authenticated_postgres`), **`EC-0004`** (Lexicon 5-arm ablation), RLS matrix (`000–013`), auth, Sentinel E2E, isolated `PostgresSaver` checkpointing, and concurrent ADR-0006 approval resume (`[200, 409]`).
- `npm run eval:pii` runs **`EC-0003`** (`pii-corpus-v1`, 520 cases) and **`EC-0005`** (`pii-corpus-v2`, 121 cases), validated against `pii-v2-baseline.json`. See [phase2-pii-baseline.md](docs/benchmark-reports/phase2-pii-baseline.md) and [EC-0005](docs/eval-cards/EC-0005-phase3-1-pii-v2-hardening.md).
- `npm run eval:lexicon` runs **`EC-0004`**, validated against `lexicon-baseline.json`. See [phase3-lexicon-ablation.md](docs/benchmark-reports/phase3-lexicon-ablation.md).
- `npm run eval:cortex` runs **`EC-0006`**, measuring monotonic authority, trace scrubbing, fault trials, and deterministic-vs-Cortex paired ablation. See [EC-0006](docs/eval-cards/EC-0006-cortex-ablation-and-approvals.md) and [phase4-cortex-ablation.md](docs/benchmark-reports/phase4-cortex-ablation.md).
- `.github/workflows/nightly-mutation.yml` runs `npm run test:mutation` daily at `02:00 UTC`.

## Known Limitations

- `@vajra/cortex` ships both `createDeterministicCortexAdapter()` and a vendor-independent OpenAI-compatible HTTP adapter (`createOpenAiCompatibleCortexAdapter`), but **no live LLM API evaluation has been executed yet** (`eval:cortex:live` requires credentials). On offline `cortex-eval-corpus-v1`, multi-agent Cortex tied single-agent (`delta = 0.00`) at `3.8×` simulated token cost.
- `apps/api/src/server.ts` wires `PiiInspectionPool` and `MAX_INSPECTION_CHARS` (`413`), but does not yet wire Cortex, Ed25519 approval keys, or Postgres consent lookups from env by default (`X-VAJRA-Approval-Token` fails closed `503` until configured).
- Phase 4.1 Task 3 expanded `stryker.config.mjs` to `9` modules (`security-baseline-v2.json` supersedes Phase 2's narrow `92.17%`); `coordinator.ts` (`49.67%`), `graph.ts` (`46.06%`), and `validators.ts` (`66.67%` pre-`validators.test.ts`) remain below `75%` and require a full nightly 9-module CI run post-Task 7.
- Phase 4 approval endpoints enforce scoped API keys (`approvals:read`, `approvals:decide`); human OIDC RBAC sessions and moving token minting out of `app_runtime` wait for Phase 7.
- `012_phase4_checkpoint_schema.sql` grants `USAGE, CREATE` on `langgraph_checkpoint` to `checkpoint_runtime`; removing `CREATE` is a follow-up now that `setupCortexCheckpointTables()` runs via admin.
- `@vajra/pii-engine` (`v0.3.0`) covers 8 structured deterministic Indian PII detectors (`confirmed`/`probable`/`possible` — format validation ≠ identity verification); free-text names and addresses (English or Hinglish) are not yet covered.
- Frozen held-out label flaw disclosed honestly: `PII-V2-SHNG-H04` (`'Node pool 98765 43210 scaled.'`) in `pii-corpus-v2.ts` remains unmutated (`53/54`) until a future `pii-corpus-v3` dataset.
- The mandatory egress re-scan catches redaction/transformer defects and policy bypasses, **not** identifiers missed by `@vajra/pii-engine` on both passes.
- `metadata.purpose` omission remains permitted (`purpose: null`); no admin API exists yet to manage `applications.allowed_purposes`.
- `@vajra/lexicon` uses `vajra-local-hash@1.0.0` (lexical feature-hash baseline, `384` dims) and exact `pgvector` search.
- `packages/pii-engine/src/validators.ts` is **now included** in `npm run test:mutation` via `ignoreStatic: true` (see [task3-mutation-baseline.md](docs/benchmark-reports/mutation/task3-mutation-baseline.md)).
- `apps/api/src/server.ts` defaults to `redactionMode: 'mask'`; `InMemoryTokenMappingStore` and `createLocalEnvKms` are dev/test adapters pending production KMS and encrypted persistent mapping storage.
- No RedForge (Phase 5), distributed OpenTelemetry/Sentry/Ledger hash chain (Phase 6), or deletion saga / dashboard / SDK (Phase 7).
- Rate limiting, concurrency cap, in-memory HMAC nonce store, and optional `AUTH_CACHE_TTL_MS` cache are per-instance.
- No external LLM provider adapter is configured in `apps/api/src/server.ts`; outbound calls fail closed.
