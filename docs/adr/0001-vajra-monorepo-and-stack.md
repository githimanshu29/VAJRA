# ADR-0001: VAJRA Monorepo, npm Workspaces, and Core Stack

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 0 (`v0.1.0-foundation`)

## Context

The engineering specification defines the architecture as a TypeScript modular monolith plus worker process, originally naming **DPDP Shield** and **pnpm workspaces**. Before scaffolding Phase 0, the project owner specified:

1. Use **VAJRA** as the project name and `@vajra/*` as the workspace package scope, while preserving subsystem codenames (`Sentinel`, `Lexicon`, `Cortex`, `Warden`, `Vault`, `Ledger`, `ShieldBench`, `RedForge`).
2. Use **npm** (`workspaces` + `package-lock.json`) instead of `pnpm` (`pnpm-workspace.yaml` + `pnpm-lock.yaml`).
3. Build **backend first**; defer the Next.js dashboard until Phase 7 as specified.

## Decision

- Root workspace name: `vajra` with `"workspaces": ["apps/*", "packages/*"]` managed exclusively by **npm** (`npm ci` in CI, `package-lock.json` committed).
- Module system: Pure ESM (`"type": "module"`) with TypeScript `5.9.x` (`NodeNext`, strict mode plus `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`, `noPropertyAccessFromIndexSignature`).
- Validation: Zod `4.x` for external request/response payloads, policy decisions, config/env loading, and Eval Card results.
- HTTP runtime: Express `5.x` + Helmet `9.x` + Pino `10.x` with strict redaction paths.
- Persistence skeleton: Drizzle ORM `0.45.x`, `drizzle-kit` `0.31.x`, and `pg` `8.x` (PostgreSQL/Neon + pgvector schemas and RLS start in Phase 1).
- Testing & evaluation: Vitest `5.x`, Supertest `7.x`, `fast-check` `5.x`, and `@vajra/shieldbench` running against `@vajra/testkit` (`RecordingMockProvider`).
- Minimum runtime requirement: Node.js `>=22.13.0` to satisfy Vitest 5 and ESLint 10 requirements.
- Package dependency discipline: `@vajra/warden` has no dependency on LLMs, databases, or Cortex; `@vajra/testkit` is never a runtime dependency of `@vajra/api`.

## Consequences

- **Positive:** Standard Node/npm tooling with zero extra package-manager installation; strict compile-time and lint-time checks across all packages and tests; clean fresh-clone test execution via Vitest source aliases while `tsc -b` emits standard `dist/` artifacts.
- **Trade-offs:** npm lacks pnpm's strict phantom-dependency isolation by default, so package `package.json` dependency lists must be reviewed carefully in code reviews. Also `pnpm` commands in the original specification translate to `npm run <script>`.
- **Follow-up:** Add Turborepo only when build/test times justify task caching. Record future runtime LLM and embedding model choices in separate ADRs once ShieldBench evaluations exist.
