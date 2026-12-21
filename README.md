# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers. It is structured as a **modular monolith** (plus a separate worker process in later phases), not microservices.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project. **It is not yet production-ready** (see [Project Status & Limitations](#project-status--known-limitations)).

> **Current status:** **Phase 7 Backend (`@vajra/worker` + `@vajra/sdk` + `016_phase7_deletion_and_outbox.sql`) complete locally; Frontend dashboard paused pending architecture discussion.** (Package version `0.1.0`; Phases 0–6 + Pre-Phase 5 hardening complete; Phase 7 adds transactional outbox, `pg-boss` v12 deletion saga + DLQ, public TypeScript SDK + Express 5 middleware, Dockerfiles, k6/Toxiproxy templates, `ADR-0011`, and `EC-0011`.)

## Project Status Matrix

| Capability                                                                                        | Status                      | Details                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------- | --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sentinel gateway (`apps/api`), Argon2id auth, rate limits, registered purposes                    | **Implemented**             | Scoped API keys, Ed25519 approval tokens (`ADR-0006`), `FORCE RLS` (`000–014`)                                                                              |
| Per-tenant/app provider allowlist (`014_provider_policies.sql`)                                   | **Implemented**             | Default-deny; caller `preferredProvider`/`allowProviderFallback` only narrow within policy; enforced across Sentinel, failover adapter, Cortex, and Lexicon |
| Explicit `VAJRA_ENV` + `NODE_ENV` test-mode guard                                                 | **Implemented**             | Unauthenticated test bypass forbidden unless **both** equal `'test'`; external vendors still fail closed without policy                                     |
| `@vajra/pii-engine` (`v0.4.0`), `@vajra/vault`, Warden, Output DLP, egress re-scan                | **Implemented**             | 8 structured Indian PII detectors, Devanagari exemption, per-finding `ObfuscationSignals`, bounded `PiiInspectionPool` (`413`/`503`)                        |
| `@vajra/lexicon` (hybrid FTS + pgvector RRF + citation checks)                                    | **Experimentally verified** | Offline `vajra-local-hash@1.0.0` lexical hash embeddings (not neural semantic quality); `EC-0004`                                                           |
| `@vajra/cortex` live Sentinel path (`runCortexEvaluation` in `coordinator.ts`)                    | **Partially integrated**    | Wired into `apps/api/src/server.ts` with Groq/Gemini failover when keys exist; stateless ADR-0006 approvals                                                 |
| `@vajra/cortex` checkpointed LangGraph path (`createCortexGraph` / `invokeAuthorizedCortexGraph`) | **Experimentally verified** | Tested in `graph.test.ts` and `checkpoint.integration.test.ts` (`PostgresSaver`), **not** called by Sentinel HTTP routes                                    |
| `@vajra/redforge` (`EC-0009`, 24 offline synthetic cases)                                         | **Experimentally verified** | Isolated loopback/`in-memory` only; deterministic Cortex offline run (`ASR = 0`, disclosed limitations)                                                     |
| Known detection gaps (`docs/security/known-gaps.json`)                                            | **Known limitation**        | Number words, base64-encoded PAN-like data, and non-Devanagari mixed Indic digits tracked as open `gap` items                                               |
| Ledger SHA-256 hash chain, external Ed25519 Merkle anchors & OTel/Sentry/Pino scrub (Phase 6)     | **Implemented**             | `@vajra/ledger`, `015_phase6_ledger_and_anchors.sql`, `EC-0010`, dashboard & runbooks (dev WORM sink; prod S3 Object Lock / DSN pending)                    |
| Deletion saga, transactional outbox, `pg-boss` v12 worker & `@vajra/sdk` (Phase 7 backend)        | **Implemented**             | `apps/worker`, `packages/sdk`, `016_phase7_deletion_and_outbox.sql`, `EC-0011`, Dockerfiles, k6/Toxiproxy templates                                         |
| Dashboard UI (Phase 7 frontend)                                                                   | **Pending discussion**      | Intentionally paused pending frontend architecture & tooling alignment                                                                                      |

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

| Codename                                 | Responsibility                                                                                | Authority                          |
| ---------------------------------------- | --------------------------------------------------------------------------------------------- | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, auth/limits, purposes, provider policy, approvals, egress re-scan, proxy   | Accept/reject API requests         |
| **Auth** (`packages/auth`)               | Opaque Argon2id API keys, Ed25519 approval tokens (`kid`), cache, HMAC                        | Verifies caller, tenant & grants   |
| **Database** (`packages/database`)       | Drizzle schema, migrations `000–014`, `FORCE RLS`, repositories                               | Enforces tenant isolation in DB    |
| **PII Engine** (`packages/pii-engine`)   | 4 offset-mapped views, 8 Indian detectors (`v0.4.0`), cross-msg same-role                     | Privacy-safe findings (no raw PII) |
| **Warden** (`packages/warden`)           | Confidence-tiered rules, Output DLP parity & monotonic decision lattice                       | Final security authority           |
| **Vault** (`packages/vault`)             | Masking, opaque tokenization & AES-256-GCM envelope encryption                                | Applies approved transformations   |
| **Lexicon** (`packages/lexicon`)         | Versioned policy RAG (FTS + pgvector hybrid RRF + citation checks + provider policy seam)     | Authorized evidence only           |
| **Cortex** (`packages/cortex`)           | `runCortexEvaluation` live path + tested `PostgresSaver` graph, Tool Gateway, scrubbing       | Recommendations; tighten only      |
| **RedForge** (`packages/redforge`)       | Isolated offline adversarial runner (`EC-0009`, `24` cases, dev-only promotion)               | Tests isolated environments only   |
| **Ledger** (`packages/ledger`)           | Tamper-evident hash-chained audit events, Ed25519 Merkle anchors & verifier (`015`)           | Records tamper-evident evidence    |
| **ShieldBench** (`packages/shieldbench`) | Datasets (`v1`/`v2`/`v3`), known gaps, Eval Cards (`EC-0001`–`EC-0010`), baselines & CI gates | Measures system behavior           |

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
npm run baseline:verify           # Verifies SHA-256 hashes in docs/baselines/pre-redforge-manifest.json
npm run test:mutation             # StrykerJS across 9 critical modules (ignoreStatic: true, nightly CI 60m timeout)
npm run test:integration          # Testcontainers PostgreSQL + pgvector: RLS (000–014), auth, Sentinel, approvals, checkpoints, Lexicon & EC-0004
npm run openapi:generate          # Regenerates docs/api/openapi.json from Zod schemas (run npm run build first)
npm run db:bootstrap              # Role-separated, checksum-verified SQL bootstrap/migration runner (000–014)
```

Bootstrapping a fresh PostgreSQL / Neon database (role separation strictly enforced):

```powershell
$env:ADMIN_DATABASE_URL="postgresql://postgres:<password>@localhost:5432/vajra"
$env:MIGRATION_DATABASE_URL="postgresql://migration_owner:<password>@localhost:5432/vajra"
npm run db:bootstrap
```

### Notable Governance Environment Variables

- `VAJRA_ENV`: `'development' | 'test' | 'staging' | 'production'`. Unauthenticated test bypass (`allowUnauthenticatedForTests: true`) is permitted **only** when both `VAJRA_ENV === 'test'` and `NODE_ENV === 'test'`.
- `GROQ_API_KEY` / `GEMINI_API_KEY` (`LLM_DEFAULT_PROVIDER`, `GROQ_MODEL=qwen/qwen3.8-27b`, `GEMINI_MODEL=gemini-2.5-flash`): wired in `apps/api/src/server.ts`, strictly gated at runtime by `public.provider_policies`.
- `PRINCIPAL_REF_SECRET` (optional, `>=32` bytes): derives tenant-scoped HMAC-SHA256 `dp_v1_<64hex>` `data_principal_ref` pseudonyms from `metadata.dataPrincipalRef`.
- `AUTH_CACHE_TTL_MS` (default `0`): opt-in short-TTL verified API-key cache (`0` = instant revocation).
- `TRUST_PROXY` (default `false`): configure explicitly behind reverse proxies.

## Database Runtime Privileges (`app_runtime`, `worker_runtime` & `checkpoint_runtime` after migrations `000–015`)

- `tenants`, `tenant_members`, `applications` (incl. `allowed_purposes`), `api_keys`, `consent_records`, **`provider_policies`**, and all 4 Lexicon tables: **`SELECT` only** for `app_runtime` (scoped by `FORCE RLS`).
- `ledger_events`: **`SELECT, INSERT` only** for `app_runtime`; **`SELECT` only** for `worker_runtime` (zero `UPDATE`/`DELETE`).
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

## Project Status & Known Limitations

- **Open PII detection gaps** registered in [known-gaps.json](docs/security/known-gaps.json) (`GAP-PII-001` number-word identifiers, `GAP-PII-002` base64-encoded PAN-like payloads, `GAP-PII-003` non-Devanagari mixed Indic digits such as ASCII+Bengali/Gujarati). ASCII+Devanagari mixed digits (`9876५४3210`) **are** detected and escalated in `v0.4.0`.
- Pure semantic prompt injections containing zero structured PII are not blocked deterministically by Warden (no ML jailbreak classifier wired).
- Free-text person names and street addresses (English or Hinglish) are not yet covered.
- Frozen held-out label flaw disclosed honestly: `PII-V2-SHNG-H04` (`'Node pool 98765 43210 scaled.'`) in `pii-corpus-v2.ts` remains unmutated (`53/54`).
- The mandatory egress re-scan catches redaction/transformer defects and policy bypasses, **not** identifiers missed by `@vajra/pii-engine` on both passes.
- `apps/api/src/server.ts` wires Groq/Gemini failover and `providerPolicies` when `DATABASE_URL` and keys are set, but does **not** yet wire Ed25519 approval keys or Postgres consent lookups from env by default (`X-VAJRA-Approval-Token` fails closed `503` until configured).
- `server.ts` defaults to `redactionMode: 'mask'`; `InMemoryTokenMappingStore` and `createLocalEnvKms` are dev/test adapters pending production KMS and encrypted persistent storage.
- `012_phase4_checkpoint_schema.sql` still grants `USAGE, CREATE` on `langgraph_checkpoint` to `checkpoint_runtime`.
- Full 9-module nightly StrykerJS run is still pending (`coordinator.ts`, `graph.ts`, and `validators.ts` scored below `75%` in earlier partial runs).
- No admin API exists yet to manage `applications.allowed_purposes` or `public.provider_policies`; configure via migrations/admin SQL.
- Rate limiting, concurrency cap, cooldown state, in-memory HMAC nonce store, and optional `AUTH_CACHE_TTL_MS` cache are per-instance.
- Ledger anchoring uses `createInMemoryWormAnchorSink()` in dev/tests; production deployments require independently administered retention-locked storage (S3 Object Lock / GCS Bucket Lock) and periodic Phase 7 worker scheduling.
- Sentry integration provides a scrubbed `ErrorReporter` seam ready for `@sentry/node` transport when `SENTRY_DSN` is provisioned.
- Phase 7 (deletion saga, dashboard UI, TypeScript SDK, production KMS, k6 load/soak) is not implemented yet.
