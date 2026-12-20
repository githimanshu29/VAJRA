# VAJRA

**VAJRA** is a developer-facing, policy-driven AI privacy, security, and governance gateway sitting between applications and external LLM providers.

> **Scope disclaimer:** VAJRA is a **DPDP-aligned technical prototype**, not legally certified or legally compliant software. Legal interpretation and compliance certification are outside the scope of this engineering project.

> **Current status:** Phase 0 (`v0.1.0-foundation`) — backend workspace foundation, Sentinel Express 5 skeleton, deterministic Warden lattice & Phase 0 stub, Drizzle/pg skeleton, recording mock provider, ShieldBench `EC-0001`, ADRs, initial STRIDE model, and CI workflow.

## Subsystems

| Codename                                 | Responsibility                                               | Authority                          |
| ---------------------------------------- | ------------------------------------------------------------ | ---------------------------------- |
| **Sentinel** (`apps/api`)                | Express 5 gateway, validation, lifecycle, provider proxy     | Accept/reject API requests         |
| **Warden** (`packages/warden`)           | Deterministic policy evaluation & monotonic decision lattice | Final security authority           |
| **Cortex** _(Phase 4)_                   | LangGraph.js orchestration and specialist agents             | Recommendations; tighten only      |
| **Lexicon** _(Phase 3)_                  | Versioned hybrid policy RAG (PostgreSQL FTS + pgvector)      | Authorized evidence only           |
| **Vault** _(Phase 2)_                    | Offset-mapped redaction, tokenization, encryption            | Applies approved transformations   |
| **Ledger** _(Phase 6)_                   | Append-only, hash-linked audit history                       | Records security-relevant evidence |
| **ShieldBench** (`packages/shieldbench`) | Datasets, Eval Cards, ablations, CI gates                    | Measures system behavior           |
| **RedForge** _(Phase 5)_                 | Isolated offline adversarial runner                          | Tests isolated environments only   |

## Core Security Invariant

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents may tighten a security decision; they must **never** relax a deterministic Warden decision. Invalid policy decisions, policy engine exceptions, and unconfigured transformers (such as `ALLOW_REDACTED` before Vault exists in Phase 2) **fail closed**.

## Prerequisites

- Node.js `>=22.13.0` (LTS recommended)
- npm `>=10.0.0` (uses **npm workspaces** — not pnpm)

## Quick Start & Verification Commands

```bash
npm install
npm run format:check
npm run lint
npm run typecheck
npm run build
npm run test:unit
npm run test:property
npm run eval:smoke
```

Or run the full Phase 0 check chain:

```bash
npm run shield:daily
```

Start the Sentinel API locally (fails closed on outbound LLM calls until a provider adapter is configured):

```bash
npm run dev
```

## Phase 0 Endpoints (`@vajra/api`)

- `GET /health/live` — liveness probe
- `GET /health/ready` — readiness probe (returns `503` when any registered check fails)
- `POST /v1/chat/completions` — OpenAI-compatible strict subset (non-streaming only) wired through the Phase 0 deterministic Warden stub

## Repository Layout (Phase 0)

```text
vajra/
├── apps/
│   └── api/                    # Sentinel Express 5 gateway
├── packages/
│   ├── shared-types/           # Shared Zod schemas, lattice types, provider contract
│   ├── config/                 # Zod env validation & redacted Pino logger
│   ├── database/               # Drizzle ORM + pg + drizzle-kit skeleton
│   ├── warden/                 # Monotonic decision lattice & Phase 0 policy stub
│   ├── testkit/                # Recording mock LLM provider & synthetic fixtures
│   └── shieldbench/            # Eval Card runner & EC-0001 smoke suite
├── docs/
│   ├── adr/                    # Architecture Decision Records
│   ├── eval-cards/             # Eval Card template and active Eval Cards
│   └── threat-model/           # Initial STRIDE + OWASP LLM/Agentic mapping
└── .github/workflows/ci.yml    # PR / branch verification pipeline
```

## Documentation

- [ADR-0001: VAJRA Monorepo, npm Workspaces, and Core Stack](docs/adr/0001-vajra-monorepo-and-stack.md)
- [ADR-0002: Deterministic Warden Authority and Fail-Closed Phase 0 Seam](docs/adr/0002-deterministic-warden-authority.md)
- [Eval Card EC-0001: Blocked Requests Never Reach Mock Provider](docs/eval-cards/EC-0001-blocked-request-no-egress.md)
- [Initial STRIDE & OWASP Threat Model](docs/threat-model/STRIDE.md)

## Known Phase 0 Limitations

- No authentication, API keys, tenant binding, or PostgreSQL RLS yet (Phase 1).
- No real PII detection or Vault redaction/tokenization yet; `evaluatePhase0Policy` is a synthetic-marker stub only (Phase 2).
- No Lexicon RAG (Phase 3), Cortex agents (Phase 4), RedForge (Phase 5), Ledger/OpenTelemetry (Phase 6), or deletion saga/dashboard/SDK (Phase 7).
- No external LLM provider adapter configured in `apps/api/src/server.ts`; outbound calls fail closed.
