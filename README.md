# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers. It is structured as a **modular monolith** (plus a separate worker process in later phases), not microservices.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project.

> **Current status:** **Phase 1 (`v0.2.0-sentinel`)** — npm workspaces monorepo, Sentinel Express 5 gateway, Argon2id API-key auth & optional HMAC helper, PostgreSQL/`pgvector` multi-tenant schema with `FORCE ROW LEVEL SECURITY` and least-privilege roles, rate/concurrency limits, per-tenant idempotency, OpenAPI 3.1 contract, ShieldBench `EC-0001`, ADRs `0001–0003`, STRIDE baseline, and CI (`verify`, `integration`, `secret-scan`).

## Subsystems

| Codename                                 | Responsibility                                                 | Authority                          |
| ---------------------------------------- | -------------------------------------------------------------- | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, auth/limits, validation, persistence, proxy | Accept/reject API requests         |
| **Auth** (`packages/auth`)               | Opaque Argon2id API keys, prefix lookup, optional HMAC signing | Verifies caller & tenant identity  |
| **Database** (`packages/database`)       | Drizzle schema, reviewed SQL roles, `FORCE RLS`, repositories  | Enforces tenant isolation in DB    |
| **Warden** (`packages/warden`)           | Deterministic policy evaluation & monotonic decision lattice   | Final security authority           |
| **Cortex** _(Phase 4)_                   | LangGraph.js orchestration and specialist agents               | Recommendations; tighten only      |
| **Lexicon** _(Phase 3)_                  | Versioned hybrid policy RAG (PostgreSQL FTS + pgvector)        | Authorized evidence only           |
| **Vault** _(Phase 2)_                    | Offset-mapped redaction, tokenization, encryption              | Applies approved transformations   |
| **Ledger** _(Phase 6)_                   | Append-only, hash-linked audit history                         | Records security-relevant evidence |
| **ShieldBench** (`packages/shieldbench`) | Datasets, Eval Cards, ablations, CI gates                      | Measures system behavior           |
| **RedForge** _(Phase 5)_                 | Isolated offline adversarial runner                            | Tests isolated environments only   |

## Core Security Invariant

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents may tighten a security decision; they must **never** relax a deterministic Warden decision. Invalid policy decisions, missing authentication, persistence failures before egress, and unconfigured transformers (`ALLOW_REDACTED` before Vault exists in Phase 2) **fail closed**.

## Prerequisites

- Node.js `>=22.13.0` (LTS recommended)
- npm `>=10.0.0` (uses **npm workspaces** — not pnpm)
- Docker Desktop _(required for `npm run test:integration` and optional local `infra/compose/docker-compose.yml`)_

## Verification Commands

```bash
npm install
npm run shield:daily          # format:check, lint, typecheck, build, test:unit, test:property, eval:smoke
npm run test:integration      # Testcontainers PostgreSQL + pgvector RLS, auth, and Sentinel E2E suites
npm run openapi:generate      # Regenerates docs/api/openapi.json from Zod 4 schemas
npm run db:bootstrap          # Role-separated, checksum-verified SQL bootstrap/migration runner
```

Bootstrapping a fresh PostgreSQL / Neon database (role separation strictly enforced):

```powershell
# Run once (and repeatably after new SQL migrations):
# - ADMIN_DATABASE_URL runs 000/001/003/005 (extensions, roles, auth_lookup function ownership)
# - MIGRATION_DATABASE_URL runs 002/004 as non-superuser migration_owner
$env:ADMIN_DATABASE_URL="postgresql://postgres:<password>@localhost:5432/vajra"
$env:MIGRATION_DATABASE_URL="postgresql://migration_owner:<password>@localhost:5432/vajra"
npm run db:bootstrap
```

Start the Sentinel API locally (fails closed on `/v1/*` if `DATABASE_URL` is omitted and on provider egress until an adapter is wired):

```bash
npm run dev
```

## Phase 1 Endpoints (`@vajra/api` — see [openapi.json](docs/api/openapi.json))

- `GET /health/live` — unauthenticated liveness probe
- `GET /health/ready` — unauthenticated readiness probe (`503` if any check fails)
- `POST /v1/chat/completions` — OpenAI-compatible strict subset (scope: `chat:complete`, optional `Idempotency-Key`, non-streaming only)
- `GET /v1/requests/:id` — tenant-scoped processing request metadata (scope: `requests:read`)
- `GET /v1/decisions/:id` — tenant-scoped security decision metadata (scope: `decisions:read`)
- `GET /v1/audit-events` — paginated tenant-scoped audit metadata (scope: `audit:read`)

## Repository Layout (Phase 1)

```text
vajra/
├── apps/
│   └── api/                    # Sentinel Express 5 gateway + OpenAPI generator
├── packages/
│   ├── shared-types/           # Shared Zod 4 schemas, lattice types, DTOs, provider contract
│   ├── config/                 # Zod env validation & redacted Pino logger
│   ├── database/               # Drizzle schema, SQL roles/FORCE RLS, tenant tx helper, repos
│   ├── auth/                   # Argon2id API keys, DB lookup, optional HMAC request signing
│   ├── warden/                 # Monotonic decision lattice & Phase 0 policy stub
│   ├── testkit/                # Recording mock LLM provider & synthetic fixtures
│   └── shieldbench/            # Eval Card runner & EC-0001 smoke suite
├── infra/compose/              # Local pgvector PostgreSQL Docker Compose file
├── docs/
│   ├── adr/                    # ADR-0001 through ADR-0003
│   ├── api/openapi.json        # Generated OpenAPI 3.1.0 contract
│   ├── eval-cards/             # Eval Card template and EC-0001
│   └── threat-model/           # STRIDE + OWASP LLM/Agentic matrix
└── .github/workflows/ci.yml    # PR / branch verification, integration & secret scan
```

## Documentation

- [ADR-0001: VAJRA Monorepo, npm Workspaces, and Core Stack](docs/adr/0001-vajra-monorepo-and-stack.md)
- [ADR-0002: Deterministic Warden Authority and Fail-Closed Phase 0 Seam](docs/adr/0002-deterministic-warden-authority.md)
- [ADR-0003: Argon2id API Keys, FORCE RLS, and OpenAPI 3.1 Contract](docs/adr/0003-auth-rls-and-tenant-isolation.md)
- [OpenAPI 3.1 Contract](docs/api/openapi.json)
- [Eval Card EC-0001: Blocked Requests Never Reach Mock Provider](docs/eval-cards/EC-0001-blocked-request-no-egress.md)
- [STRIDE & OWASP Threat Model](docs/threat-model/STRIDE.md)

## Known Limitations (Post-Phase 1)

- No real PII detection, Unicode offset-mapped inspection, or Vault redaction/tokenization yet; `evaluatePhase0Policy` is a synthetic-marker stub only (Phase 2).
- No Lexicon RAG (Phase 3), Cortex agents (Phase 4), RedForge (Phase 5), Ledger hash-chaining / OpenTelemetry / Sentry (Phase 6), or deletion saga / dashboard / SDK (Phase 7).
- Rate limiting (`IP`, `tenant`, and `API key` quotas), concurrency cap, and in-memory HMAC nonce store are per-instance (distributed store deferred until multi-replica deployment). Set `TRUST_PROXY` explicitly behind a reverse proxy or load balancer.
- No external LLM provider adapter configured in `apps/api/src/server.ts`; outbound calls fail closed.
