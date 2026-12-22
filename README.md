# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers. It is structured as a **modular monolith** (plus a separate worker process in later phases), not microservices.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project. **It is not yet production-ready** (see [Project Status & Limitations](#project-status--known-limitations)).

> **Current status:** **Phases 0–7 complete locally (including `@vajra/worker`, `@vajra/sdk`, `016_phase7_deletion_and_outbox.sql`, `017_worker_ledger_append.sql`, `018_consent_evidence_and_retention.sql`, and the `@vajra/web` Sovereign Ledger & Redaction Desk console).** Package version `0.1.0`. Live Sentinel + Neon (`000–018`) + Groq/Gemini + `@vajra/worker` + `@vajra/web` (auth/RBAC/CSRF, Desk, Queue/Approvals, Erasure, Ledger, Vendors, Bench), Testcontainers integration (`11/11`), `eval:lexicon`, live Toxiproxy fault injection, live authenticated `k6` soak, `gitleaks` (`47` commits, `0` leaks), and targeted 8-module StrykerJS hardening (`80.89%`, every configured module `>= 76.38%`) are verified; production cloud infrastructure integrations (KMS, persistent Vault store, S3 Object Lock WORM sink, Sentry DSN, distributed rate limits) and a single uninterrupted 14-module nightly StrykerJS run remain open.

## Project Status Matrix

| Capability                                                                                        | Status                      | Details                                                                                                                                                                   |
| ------------------------------------------------------------------------------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sentinel gateway (`apps/api`), Argon2id auth, rate limits, registered purposes                    | **Implemented**             | Scoped API keys, env-wired Ed25519 approval tokens (`ADR-0006`), `FORCE RLS` (`000–018`), spent-token outage protection                                                   |
| Per-tenant/app provider allowlist (`014_provider_policies.sql`)                                   | **Implemented**             | Default-deny; caller `preferredProvider`/`allowProviderFallback` only narrow within policy; enforced across Sentinel, failover adapter, Cortex, and Lexicon               |
| Explicit `VAJRA_ENV` + `NODE_ENV` test-mode guard                                                 | **Implemented**             | Unauthenticated test bypass forbidden unless **both** equal `'test'`; external vendors still fail closed without policy                                                   |
| `@vajra/pii-engine` (`v0.5.0`), `@vajra/vault`, Warden, Output DLP, egress re-scan                | **Implemented**             | Dotted/paren `+91` phones, bounded multi-msg (`5` msgs / `256` edge) + cross-role splits, English digit words, obfuscated email, reversed PAN, bounded Base64/Hex         |
| `@vajra/lexicon` (hybrid FTS + pgvector RRF + citation checks)                                    | **Experimentally verified** | Offline `vajra-local-hash@1.0.0` lexical hash embeddings (not neural semantic quality); `EC-0004`                                                                         |
| `@vajra/cortex` live Sentinel path (`runCortexEvaluation` in `coordinator.ts`)                    | **Partially integrated**    | Wired into `apps/api/src/server.ts` with Groq/Gemini failover when keys exist; stateless ADR-0006 approvals                                                               |
| `@vajra/cortex` checkpointed LangGraph path (`createCortexGraph` / `invokeAuthorizedCortexGraph`) | **Experimentally verified** | Tested in `graph.test.ts` and `checkpoint.integration.test.ts` (`PostgresSaver`), **not** called by Sentinel HTTP routes                                                  |
| `@vajra/redforge` (`EC-0009`, frozen v1 `24` + v2 `208` synthetic cases)                          | **Experimentally verified** | Isolated loopback/`in-memory` only; seeded taxonomy generator (not autonomous agent) + exact Clopper-Pearson 95% bounds                                                   |
| Known detection gaps (`docs/security/known-gaps.json`)                                            | **Known limitation**        | `GAP-PII-001` (English digit words) and `GAP-PII-002` (bounded Base64/Hex) mitigated in `v0.5.0`; `GAP-PII-003` (non-Devanagari mixed Indic digits) remains open          |
| Ledger SHA-256 hash chain, external Ed25519 Merkle anchors & OTel/Sentry/Pino scrub (Phase 6)     | **Implemented**             | `@vajra/ledger`, `015_phase6_ledger_and_anchors.sql`, `017`, `EC-0010`, scheduled worker anchor cycle (dev local-fs sink; fails closed in staging/prod without WORM sink) |
| Deletion saga, transactional outbox, `pg-boss` v12 worker & `@vajra/sdk` (Phase 7 backend)        | **Implemented**             | `apps/worker`, `packages/sdk`, `016_phase7_deletion_and_outbox.sql`, `018_consent_evidence_and_retention.sql`, `EC-0011`, Dockerfiles, k6/Toxiproxy templates             |
| Dashboard UI (`apps/web`, `@vajra/web`)                                                           | **Implemented**             | Next.js 16 + self-hosted `next/font/local` offline build, session/RBAC/CSRF/tenant-bound BFF auth (`ADR-0013`), `/login` auto-redirect & Sign out + 6 operational screens |

## Authoritative Cortex Execution Path

Sentinel (`apps/api/src/app.ts`) executes **`runCortexEvaluation` (`packages/cortex/src/coordinator.ts`)** — **not** `PostgresSaver` LangGraph interrupts — for `agentic_analysis` non-`BLOCK` requests. Approval pause/resume uses stateless single-use Ed25519 tokens (`approval_grants`, [ADR-0006](docs/adr/0006-signed-approval-resume-protocol.md)). See [ADR-0009](docs/adr/0009-provider-governance-and-cortex-path.md) for the full comparison table and architecture diagram.

## Preliminary Live Cortex 3-Arm Evaluation (Honest Findings)

A paced live evaluation ([report](docs/benchmark-reports/cortex/task4-live-paced-groq-gemini-run-2026-12-22.md)) ran **`failover(groq->gemini)`** (`qwen/qwen3.8-27b` ↔ `gemini-2.5-flash`, `--delay-ms=4000`, `11` bidirectional failovers) on the **20-case synthetic development dataset** `phase4.1-cortex-eval-corpus-v1.0.0`:

| Architecture                 |          Accuracy | Failure Rate |       p50 / p95 Latency | Total Real Tokens (in / out) |
| ---------------------------- | ----------------: | -----------: | ----------------------: | ---------------------------: |
| Arm A — Deterministic Warden | **85%** (`17/20`) |         `0%` |        `0.37 / 2.28 ms` |                          `0` |
| Arm B — Single-Agent (live)  |   `75%` (`15/20`) |         `0%` |   `993.17 / 4272.30 ms` |   `11,421` (`9,919 / 1,502`) |
| Arm C — Multi-Agent (live)   |   `65%` (`13/20`) |        `10%` | `4282.41 / 11480.41 ms` | `51,820` (`35,239 / 16,581`) |

- These results are **preliminary** from a small **20-case synthetic development dataset**. They do **not** establish generalization to production workloads, and no confidence intervals or statistical-significance claims are made from `N = 20`.
- **Deterministic Warden outperformed both LLM arms** on accuracy, latency, reliability, and cost. Multi-agent Cortex (`Arm C`) trailed single-agent (`Arm B`) by `-0.10` accuracy while using **`4.54×` more tokens** and **`2.69×` higher p95 latency**.
- Multi-agent orchestration remains available for experimentation and shadow-mode evaluation, **not** as a default replacement for deterministic Warden. A larger independently reviewed evaluation is planned.
- All three arms maintained `tracePiiLeakCount = 0`, `relaxationsBelowBase = 0`, `FPR = 0`, and `FNR = 0` on this corpus.

## Subsystems

| Codename                                 | Responsibility                                                                                          | Authority                          |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, auth/limits, purposes, provider policy, approvals, egress re-scan, proxy             | Accept/reject API requests         |
| **Auth** (`packages/auth`)               | Opaque Argon2id API keys, Ed25519 approval tokens (`kid`), cache, HMAC                                  | Verifies caller, tenant & grants   |
| **Database** (`packages/database`)       | Drizzle schema, migrations `000–018`, `FORCE RLS`, repositories, `pg` error handlers                    | Enforces tenant isolation in DB    |
| **PII Engine** (`packages/pii-engine`)   | Offset-mapped views, 8 Indian detectors (`v0.5.0`), multi-msg/cross-role & obf detectors                | Privacy-safe findings (no raw PII) |
| **Warden** (`packages/warden`)           | Confidence-tiered rules, Output DLP parity & monotonic decision lattice                                 | Final security authority           |
| **Vault** (`packages/vault`)             | Masking, opaque tokenization & AES-256-GCM envelope encryption                                          | Applies approved transformations   |
| **Lexicon** (`packages/lexicon`)         | Versioned policy RAG (FTS + pgvector hybrid RRF + citation checks + provider policy seam)               | Authorized evidence only           |
| **Cortex** (`packages/cortex`)           | `runCortexEvaluation` live path + tested `PostgresSaver` graph, Tool Gateway, scrubbing                 | Recommendations; tighten only      |
| **RedForge** (`packages/redforge`)       | Isolated offline adversarial runner (`EC-0009`, `24` cases, dev-only promotion)                         | Tests isolated environments only   |
| **Ledger** (`packages/ledger`)           | Tamper-evident hash-chained audit events, Ed25519 Merkle anchors & verifier (`015`, `017`)              | Records tamper-evident evidence    |
| **Worker** (`apps/worker`)               | `pg-boss` v12 deletion saga, outbox relay, DLQ (`016`), scheduled anchor cycle (`017`/`018`)            | Asynchronous erasure & anchoring   |
| **SDK** (`packages/sdk`)                 | Zod-validated TypeScript client & fail-closed Express 5 middleware                                      | Public integration layer           |
| **Web** (`apps/web`)                     | Next.js 16 BFF console (zero browser secrets; `Desk`, `Queue`, `Ledger`, `Erasure`, `Vendors`, `Bench`) | Human operations & evidence UI     |
| **ShieldBench** (`packages/shieldbench`) | Datasets (`v1`/`v2`/`v3`), known gaps, Eval Cards (`EC-0001`–`EC-0011`), baselines & CI gates           | Measures system behavior           |

## Core Security Invariant

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents may tighten a security decision; they must **never** relax a deterministic Warden decision. Invalid policy decisions, missing authentication, unregistered processing purposes, missing/disabled/empty provider policies, unauthorized primary or fallback providers, unsafe test-mode environment combinations, missing `PRINCIPAL_REF_SECRET` when `metadata.dataPrincipalRef` is sent, persistence failures across any decision branch, `tokenize` mode without a configured `VaultService`, invalid/forged Cortex outputs, residual actionable/obfuscated findings on the **mandatory egress re-scan** (both `ALLOW_UNMODIFIED` and `ALLOW_REDACTED`), and outbound Verhoeff-valid Aadhaar or obfuscated-finding leaks **fail closed**.

## Prerequisites

- Node.js `>=22.13.0` (verified on `v24.20.0`)
- npm `>=10.0.0` (uses **npm workspaces** — not pnpm)
- Docker Desktop _(required for `npm run test:integration`, `npm run eval:lexicon`, and optional local `infra/compose/docker-compose.yml`)_

## Verification Commands

```bash
npm install
npm run dev:web                   # Starts @vajra/web Next.js console on http://localhost:3001
npm run build:web                 # Builds @vajra/web only (root `npm run build` builds backend + web)
npm run shield:daily              # format:check, lint, typecheck, build, test:unit, test:property, eval:smoke
npm run eval:pii                  # PII benchmark on v1 (520) + v2 (121) + v3 (22 benign/suspicious Devanagari & obf)
npm run eval:pii:perf             # Inspection p50/p95/p99 + concurrent event-loop delay benchmark & regression gates
npm run eval:lexicon              # Testcontainers pgvector Lexicon 5-arm ablation vs baselines/lexicon-baseline.json
npm run eval:cortex               # EC-0006 Cortex monotonic authority, trace scrub, fault trials & paired ablation
npm run eval:cortex:deterministic # 3-arm (deterministic vs single-agent vs 4-agent) offline evaluation
npm run eval:cortex:replay        # 3-arm offline replay against scrubbed synthetic fixture cassette
npm run eval:cortex:live          # Opt-in paced live LLM 3-arm run (--delay-ms=4000, Groq/Gemini or CORTEX_LLM_*)
npm run eval:cortex:compare       # Alias for 3-arm paired comparison (offline deterministic baseline)
npm run redforge:smoke            # Isolated offline RedForge suite (EC-0009, 24 cases, vs redforge-baseline.json)
npm run baseline:verify           # Verifies SHA-256 hashes in docs/baselines/pre-redforge-manifest.json (CRLF-safe)
npm run test:mutation             # StrykerJS across 14 critical modules (ignoreStatic: true, nightly CI 60m timeout)
npm run test:integration          # Testcontainers PostgreSQL + pgvector: RLS (000–018), auth, Sentinel, approvals, checkpoints, Lexicon, Ledger & Deletion
npm run openapi:generate          # Regenerates docs/api/openapi.json from Zod schemas (run npm run build first)
npm run db:bootstrap              # Role-separated, checksum-verified SQL bootstrap/migration runner (000–018; loads root .env; CRLF-safe hashes)
npm run db:seed:dev               # Dev-only idempotent seed for local-dev tenant, app, provider_policies & one-time API key
```

Bootstrapping a fresh PostgreSQL / Neon database (role separation strictly enforced):

```powershell
$env:ADMIN_DATABASE_URL="postgresql://postgres:<password>@localhost:5432/vajra"
$env:MIGRATION_DATABASE_URL="postgresql://migration_owner:<password>@localhost:5432/vajra"
npm run db:bootstrap
npm run db:seed:dev   # Development only — refuses staging/production; prints one-time VAJRA_API_KEY
```

> **Neon PostgreSQL 16/17 note:** Because `neondb_owner` is non-superuser, grant `INHERIT TRUE, SET TRUE` on `migration_owner`, `auth_lookup`, and `checkpoint_runtime` to `neondb_owner`, and temporarily `GRANT CREATE ON SCHEMA public TO auth_lookup;` while running `db:bootstrap` (then immediately `REVOKE CREATE ON SCHEMA public FROM auth_lookup;`). For `pg-boss` v12 first-time bootstrap under `worker_runtime`, temporarily `GRANT CREATE ON DATABASE neondb TO worker_runtime;` so `pgboss` tables are owned by `worker_runtime`, then immediately `REVOKE CREATE ON DATABASE neondb FROM worker_runtime;`. Migrations `000–018` verified cleanly on Neon with zero checksum edits.

### Notable Governance Environment Variables

- `VAJRA_ENV`: `'development' | 'test' | 'staging' | 'production'`. Unauthenticated test bypass (`allowUnauthenticatedForTests: true`) is permitted **only** when both `VAJRA_ENV === 'test'` and `NODE_ENV === 'test'`.
- `GROQ_API_KEY` / `GEMINI_API_KEY` (`LLM_DEFAULT_PROVIDER`, `GROQ_MODEL=qwen/qwen3.8-27b`, `GEMINI_MODEL=gemini-2.5-flash`): wired in `apps/api/src/server.ts`, strictly gated at runtime by `public.provider_policies`.
- `APPROVAL_SIGNING_KEY_ID`, `APPROVAL_PRIVATE_KEY_PEM`, `APPROVAL_PUBLIC_KEYS_JSON` (optional): wired via `apps/api/src/approvals-config.ts` for ADR-0006 Ed25519 approval tokens (fails closed `503` when unset).
- `PRINCIPAL_REF_SECRET` (optional, `>=32` bytes): derives tenant-scoped HMAC-SHA256 `dp_v1_<64hex>` `data_principal_ref` pseudonyms from `metadata.dataPrincipalRef` and erasure requests.
- `WORKER_DATABASE_URL`, `WORKER_TENANT_IDS`, `WORKER_OUTBOX_POLL_INTERVAL_MS` (default `2000`), `WORKER_ANCHOR_INTERVAL_MS` (default `60000`), `WORKER_ANCHOR_DIR`, `WORKER_LEDGER_SIGNING_KEY_ID`, `WORKER_LEDGER_PRIVATE_KEY_PEM`: configures `@vajra/worker` to load `.env`, connect as `worker_runtime`, poll `drainTenantOutboxBatch()`, and run scheduled `runTenantAnchorCycle()` per allowlisted tenant UUID under `FORCE RLS` (fails closed in `staging`/`production` without a real WORM sink).
- `AUTH_CACHE_TTL_MS` (default `0`): opt-in short-TTL verified API-key cache (`0` = instant revocation).
- `TRUST_PROXY` (default `false`): configure explicitly behind reverse proxies.

## Database Runtime Privileges (`app_runtime`, `worker_runtime` & `checkpoint_runtime` after migrations `000–018`)

- `tenants`, `tenant_members`, `applications` (incl. `allowed_purposes`), `api_keys`, `consent_records`, **`provider_policies`**, and all 4 Lexicon tables: **`SELECT` only** for `app_runtime` (scoped by `FORCE RLS`).
- `ledger_events`: **`SELECT, INSERT` only** for `app_runtime`; **`SELECT, INSERT` (strictly `actor_type = 'worker'`)** for `worker_runtime` (`017`, zero `UPDATE`/`DELETE`).
- `ledger_anchors`: **`SELECT` only** for `app_runtime`; **`SELECT, INSERT` only** for `worker_runtime` (zero `UPDATE`/`DELETE`; Ed25519 private keys sit outside PostgreSQL).
- `processing_requests`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, route, http_status, completed_at)` only**.
- `cortex_threads`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, updated_at, expires_at)` only**; internal LangGraph tables live in `langgraph_checkpoint` owned outside `app_runtime`.
- `approval_grants`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (state, consumed_at, consumed_by_request_id)` only**.
- `security_decisions`, `audit_events`: append-only **`SELECT`, `INSERT` only**.
- `vajra_schema_migrations`: inaccessible to `app_runtime`.

## Current Endpoints (`@vajra/api` — see [openapi.json](docs/api/openapi.json))

- `GET /health/live` — unauthenticated liveness probe
- `GET /health/ready` — unauthenticated readiness probe (`503` if any check fails)
- `GET /v1/providers` — policy-filtered list of allowed downstream LLM providers & cooldown status (scope: `chat:complete`; `403` when policy missing/disabled/empty; zero secrets)
- `POST /v1/chat/completions` — OpenAI-compatible strict subset (scope: `chat:complete`, non-streaming only, caller `metadata` stripped before egress; unregistered `metadata.purpose` → `403 unregistered_purpose`; unauthorized `preferredProvider` or missing/disabled policy → `403`; idempotency status replay `200` / mismatch `409`; optional `X-VAJRA-Approval-Token` per [ADR-0006](docs/adr/0006-signed-approval-resume-protocol.md); oversized body → `413`; mandatory egress re-scan)
- `GET /v1/approvals/:requestId/preview` — privacy-safe pending approval metadata preview (scope: `approvals:read`)
- `POST /v1/approvals/:requestId/decide` — approve (mint single-use Ed25519 token) or reject pending review requests (scope: `approvals:decide`)
- `GET /v1/requests/:id`, `GET /v1/decisions/:id`, `GET /v1/audit-events` — tenant-scoped metadata endpoints
- `GET /v1/ledger/events` — paginated tenant-scoped tamper-evident hash-chained ledger metadata (scope: `audit:read`)
- `GET /v1/ledger/verify` — verifies hash-chain continuity, Merkle roots, Ed25519 signatures, and external WORM anchors (scope: `audit:read`; `x-vajra-ledger-intact` header)
- `POST /v1/deletion-requests`, `GET /v1/deletion-requests/:id`, `POST /v1/deletion-requests/:id/retry` — idempotent data-principal deletion saga (scopes: `deletions:write`, `deletions:read`; `providerDeletionClaimed: false` DB CHECK)
- `GET /v1/metrics` — Prometheus-format operational metrics (scope: `audit:read`; zero raw PII/secrets)

## Observability & Operational Runbooks

- [slos-and-langsmith-comparison.md](docs/observability/slos-and-langsmith-comparison.md) — LangSmith vs OpenTelemetry vs Pino/Sentry layer separation and prototype SLOs
- [grafana-vajra-dashboard.json](docs/observability/grafana-vajra-dashboard.json) — dashboard panels bound to `GET /v1/metrics`
- Runbooks: [ledger-tamper-response.md](docs/runbooks/ledger-tamper-response.md), [provider-failover-and-outage.md](docs/runbooks/provider-failover-and-outage.md), [pii-egress-or-worker-incident.md](docs/runbooks/pii-egress-or-worker-incident.md)

## Verification Snapshot (2026-12-22)

| Check                                                       | Status     | Measured Result                                                                                                                                                                                                                                                                                                                                                                                 |
| ----------------------------------------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Neon migrations (`000–018`)                                 | **PASS**   | All `19` SQL files applied unmodified (`018` adds `consent_evidence_events` and `deletion_jobs.retention_expires_at`); `public` ACL keeps `auth_lookup` `USAGE`-only; `worker_runtime` has `pgboss` (`13` owned tables), `db_create: false`, `public_create: false`.                                                                                                                            |
| Testcontainers integration (`npm run test:integration`)     | **PASS**   | `11/11` suites (`22/22` tests) pass against `pgvector/pgvector:0.8.7-pg17`, verifying `000–018` RLS policies (`017` worker ledger append, `018` consent evidence & retention).                                                                                                                                                                                                                  |
| Lexicon hybrid RAG gate (`npm run eval:lexicon`)            | **PASS**   | `baselineGate.passed: true`, `0` violations, `0` cross-tenant/stale/unauthorized/forged leaks, `recallAt5 = 1`, `mrr = 0.9583`.                                                                                                                                                                                                                                                                 |
| Baseline manifest (`npm run baseline:verify`)               | **PASS**   | CRLF-safe SHA-256 verification passed across `9` frozen datasets, `6` baselines, and `12` eval cards.                                                                                                                                                                                                                                                                                           |
| Live E2E (`@vajra/web` + Sentinel + Neon + Groq/Gemini)     | **PASS**   | `Invoice A18` (`200`, `groq`), `Devanagari` (`200`, `gemini`, redacted, no false `202`), `PAN` (`200`, `auto->groq`, redacted), `Aadhaar` (`403`, `0` egress), `ZWSP Obf` (`202` → preview `0` raw PAN leaks → Ed25519 mint → resend `200` `inputRedacted: true` → replay `409`, `0` egress), `Ledger /verify` (`intact: true`, `18` events).                                                   |
| Live Queue / Erasure / `@vajra/worker` E2E on Neon          | **PASS**   | `POST /api/vajra/deletions` → `202 queued` → outbox poll → `pg-boss` v12 → saga `completed` in ~`4s` (`providerDeletionClaimed: false`, `worker`-attributed `deletion.completed` recorded in `ledger_events`, Ledger `intact: true`).                                                                                                                                                           |
| Live Toxiproxy (`2.11.0`) fault injection                   | **PASS**   | Baseline `200`, `reset_peer` → `503 auth_unavailable`, `3000ms` latency → `503 auth_unavailable`, recovery → `200` (`0` crashes, `0` raw leaks). Caught & fixed 2 real `pg` crash bugs (missing `pool.on('error')` in `client.ts` and `client.on('error')` in `tenant-context.ts`).                                                                                                             |
| Live authenticated `k6` soak (`10` VUs, `20s`)              | **PASS**   | `326/326` (`100%`), `0.00%` failed, `652/652` checks (`status 200`, `X-Vajra-Input-Redacted: true`), `16.29 req/s`, `avg = 239.2 ms`, `p(95) = 365.36 ms`, `0` raw PAN leaks across `328` mock provider calls (real Argon2id + RLS + PII `v0.5.0` + Vault + Ledger).                                                                                                                            |
| `k6` liveness load (`grafana/k6:latest`, `10` VUs, `15s`)   | **PASS**   | `701/701` (`100%`), `0.00%` failed, `46.36 req/s`, `p(95) = 32.63 ms` (`< 250 ms`).                                                                                                                                                                                                                                                                                                             |
| Docker smoke builds (`Dockerfile.api`, `Dockerfile.worker`) | **PASS**   | Fixed both to run `npx tsc -b` (instead of root `npm run build`); `vajra-api:smoke` booted on `node:22-alpine` (`production`, non-root `vajra`, `/health/live` `200` in `2.4 ms`).                                                                                                                                                                                                              |
| Targeted StrykerJS (8 newly-added / previously-low modules) | **PASS**   | **`80.89%` total / `82.59%` covered** (`1,139` killed, `42` timeout, `249` survived, `30` no cov across `1,460` mutants; every configured module `>= 76.38%`, `thresholds.break: 75` unchanged). Full uninterrupted 14-module run runs in nightly CI.                                                                                                                                           |
| Secret scan (`gitleaks`, git history)                       | **PASS**   | `47` commits scanned (`3.04 MB`), `0` leaks found.                                                                                                                                                                                                                                                                                                                                              |
| Visual browser audit (Playwright `chromium-1259`)           | **PASS**   | All 6 desktop routes (`1440×900` light + Iron-Slate dark) + 4 mobile routes (`390×844`): `0` console/page errors, `0` failed requests, `0` overflow, all 3 fonts loaded, live Devanagari `200` + acetate reveal, Ledger `INTACT`, mobile drawer verified. Fixed 4 visual defects (`devIndicators: false`, Ledger `tbody` spine clipping, single-line chart labels, Vendors single-line status). |
| Branch sync (`main` ↔ `feature`)                            | **Synced** | `main` and `origin/main` kept fast-forwarded with `feature` (`--ff-only`).                                                                                                                                                                                                                                                                                                                      |

### StrykerJS Scores (14 Configured Modules in `stryker.config.mjs`)

| Module                                        |      Total | Covered | Killed | Timeout | Survived | No Cov | Source Run           |
| --------------------------------------------- | ---------: | ------: | -----: | ------: | -------: | -----: | -------------------- |
| `packages/warden/src/deterministic-policy.ts` | **95.86%** |  95.86% |    162 |       0 |        7 |      0 | Prior 9-mod baseline |
| `packages/shared-types/src/provider.ts`       | **92.26%** |  92.26% |    143 |       0 |       12 |      0 | 2026-12-22 targeted  |
| `packages/warden/src/lattice.ts`              | **91.89%** |  94.44% |     33 |       1 |        2 |      1 | Prior 9-mod baseline |
| `packages/ledger/src/merkle.ts`               | **88.64%** |  92.86% |     34 |       5 |        3 |      2 | 2026-12-22 targeted  |
| `packages/vault/src/redactor.ts`              | **88.42%** |  89.36% |     84 |       0 |       10 |      1 | Prior 9-mod baseline |
| `apps/worker/src/deletion-saga.ts`            | **86.96%** |  87.50% |    140 |       0 |       20 |      1 | 2026-12-22 targeted  |
| `packages/pii-engine/src/validators.ts`       | **85.06%** |  89.70% |    148 |       0 |       17 |      9 | Prior 9-mod baseline |
| `packages/auth/src/approval-token.ts`         | **84.78%** |  87.31% |    117 |       0 |       17 |      4 | Prior 9-mod baseline |
| `packages/cortex/src/coordinator.ts`          | **83.21%** |  86.51% |    102 |       7 |       17 |      5 | 2026-12-22 targeted  |
| `packages/ledger/src/signing.ts`              | **81.82%** |  87.10% |     27 |       0 |        4 |      2 | 2026-12-22 targeted  |
| `packages/pii-engine/src/overlap.ts`          | **80.73%** |  82.24% |     86 |       2 |       19 |      2 | Prior 9-mod baseline |
| `packages/pii-engine/src/normalization.ts`    | **77.62%** |  77.99% |    452 |      30 |      136 |      3 | 2026-12-22 targeted  |
| `packages/ledger/src/hash-chain.ts`           | **77.27%** |  77.27% |     34 |       0 |       10 |      0 | 2026-12-22 targeted  |
| `packages/cortex/src/graph.ts`                | **76.38%** |  81.50% |    207 |       0 |       47 |     17 | 2026-12-22 targeted  |

> _Note:_ The 8 targeted modules re-measured on 2026-12-22 total **`80.89%` (`1,181 / 1,460`)**; combining them with the 6 unchanged prior baseline modules projects **`83.13%` (`1,814 / 2,182`)**. A single uninterrupted 14-module run has not yet been executed locally; nightly CI executes `npm run test:mutation`.

## Project Status & Known Limitations

- **Open PII detection gaps** registered in [known-gaps.json](docs/security/known-gaps.json): `GAP-PII-001` (English digit-word phones/Aadhaar mitigated in `v0.5.0`; partial spoken PAN fragments & non-English number words remain open), `GAP-PII-002` (single-layer bounded Base64/Hex mitigated in `v0.5.0`; nested encodings remain out of scope), and `GAP-PII-003` (`open`: non-Devanagari mixed Indic digits such as ASCII+Bengali/Gujarati). ASCII+Devanagari mixed digits (`9876५४3210`) **are** detected and escalated.
- Pure semantic prompt injections containing zero structured PII are not blocked deterministically by Warden (no ML jailbreak classifier wired).
- Free-text person names and street addresses (English or Hinglish) are not yet covered.
- Frozen held-out label flaw disclosed honestly: `PII-V2-SHNG-H04` (`'Node pool 98765 43210 scaled.'`) in `pii-corpus-v2.ts` remains unmutated (`53/54`).
- The mandatory egress re-scan catches redaction/transformer defects and policy bypasses, **not** identifiers missed by `@vajra/pii-engine` on both passes.
- `apps/api/src/server.ts` wires Groq/Gemini failover, `providerPolicies`, `ledger`, `deletions`, and optional Ed25519 approval keys (`APPROVAL_SIGNING_KEY_ID` / `APPROVAL_PRIVATE_KEY_PEM` / `APPROVAL_PUBLIC_KEYS_JSON` via `approvals-config.ts`). Postgres consent lookups are not yet wired into `server.ts`.
- `PiiInspectionPool` separates cold-start `startupTimeoutMs` (default `max(taskTimeoutMs, 10_000)`) from per-task `taskTimeoutMs` (`1000 ms` default) so V8/ESM startup does not trip task timeouts.
- `server.ts` defaults to `redactionMode: 'mask'`; `InMemoryTokenMappingStore` and `createLocalEnvKms` are dev/test adapters pending production KMS and encrypted persistent storage.
- `012_phase4_checkpoint_schema.sql` still grants `USAGE, CREATE` on `langgraph_checkpoint` to `checkpoint_runtime`.
- All 14 configured modules in `stryker.config.mjs` now measure **`>= 76.38%`** (`normalization.ts` lifted from `65.38%` → **`77.62%`**; 8 targeted modules total **`80.89%`**; `thresholds.break: 75` unchanged).
- No admin API exists yet to manage `applications.allowed_purposes` or `public.provider_policies`; configure via migrations/admin SQL.
- Rate limiting, concurrency cap, cooldown state, in-memory HMAC nonce store, and optional `AUTH_CACHE_TTL_MS` cache are per-instance.
- Ledger anchoring uses a durable local-fs sink in dev (`WORKER_ANCHOR_DIR`) and `createInMemoryWormAnchorSink()` in tests; production deployments fail closed unless independently administered retention-locked storage (S3 Object Lock / GCS Bucket Lock) is wired.
- Sentry integration provides a scrubbed `ErrorReporter` seam ready for `@sentry/node` transport when `SENTRY_DSN` is provisioned.
- Production KMS, persistent Vault token store, distributed rate limiting/auth cache, real S3/GCS WORM anchor sink, and a single uninterrupted 14-module local StrykerJS run remain pending.
