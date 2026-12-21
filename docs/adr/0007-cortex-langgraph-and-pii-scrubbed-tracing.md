# ADR-0007: Cortex LangGraph Orchestration, Isolated Checkpoints, and PII-Scrubbed Tracing

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 4 (`v0.5.0-cortex`)

## Context

Phase 4 introduces **Cortex** (`@vajra/cortex`) — the 4-agent LangGraph.js orchestration layer for requests routed to `agentic_analysis` (for example, genuine Unicode evasion paired with PII findings, or ambiguous invalid-checksum identifiers), together with the implementation of [ADR-0006](0006-signed-approval-resume-protocol.md).

Agentic security workflows fail in four concrete ways without hard structural controls:

1. **Authority inversion**: an LLM agent or prompt-injected output relaxes a deterministic `BLOCK` or `REQUIRE_HUMAN_APPROVAL` verdict.
2. **Over-privileged tools / checkpoint leakage**: LangGraph's internal Postgres tables are not protected by application-table RLS, and unrestricted tools let agents escape tenant boundaries.
3. **Raw PII / secret leakage in telemetry**: sending unredacted agent inputs or approval tokens to external tracing backends violates data minimization.
4. **Silent setup privilege creep**: `PostgresSaver.setup()` unconditionally executes `CREATE SCHEMA IF NOT EXISTS`, tempting teams to grant database-level `CREATE` to runtime roles.

## Decision

1. **Sanitized State & Capability-Allowlisted Tool Gateway (`@vajra/cortex`):**
   - `sanitizeCortexState()` enforces a `z.strictObject` metadata-only state (zero raw prompts, PII text, API keys, DEKs, Vault mappings, or raw principal IDs).
   - `AGENT_TOOL_CAPABILITIES` restricts agents to read-only tools (`classifier: []`, `policy_analyst: ['lexicon_search', 'policy_catalog']`, `risk_assessor: ['consent_lookup']`, `remediation: ['policy_catalog']`). No shell, eval, raw SQL, or unrestricted HTTP tools exist.
   - The gateway injects `tenantId`, `jurisdiction`, safe policy classifications (`['public', 'internal']`), and `dataPrincipalRef`; agents cannot override them. Call-count budgets are enforced inside the gateway.

2. **Four-Agent LangGraph Workflow & Monotonic Warden Authority:**
   - Graph topology (`@langchain/langgraph@1.8.1`): `prepare` → parallel `[run_classifier, run_policy_analyst, run_risk_assessor]` → `join` → `run_remediation` → `validate_and_warden` → conditional `human_approval_interrupt` (`interrupt()` / `Command({ resume })`).
   - Node names are prefixed (`run_*`) to avoid collisions with state channel keys.
   - Every agent output is typed `unknown` at the `CortexModelAdapter` seam, Zod-validated before checkpointing, and every policy citation is verified against passages actually retrieved through the gateway in that run.
   - Invalid outputs or forged citations fail closed to `BLOCK`. Budget exhaustion, timeouts, or adapter exceptions escalate to `>= REQUIRE_HUMAN_APPROVAL`. Recommendations pass strictly through `applyMonotonicRecommendations` / `maxRestriction`.
   - Ship `createDeterministicCortexAdapter()` as the reproducible offline baseline; live LLM adapters plug in behind the same Zod-validated seam later.

3. **Isolated Checkpoint Schema & Tenant Thread Registry (`011`, `012`):**
   - Store LangGraph's internal tables in dedicated schema `langgraph_checkpoint` (inaccessible to `app_runtime`, `worker_runtime`, and `auth_lookup`).
   - Run `setupCortexCheckpointTables(adminPool, 'langgraph_checkpoint')` once during deployment bootstrap, leaving `checkpoint_runtime` strictly DML-only (`SELECT`, `INSERT`, `UPDATE`, `DELETE` — no `CREATE`, `DROP`, `TRUNCATE`).
   - Mirror opaque UUID `thread_id` ownership in `public.cortex_threads` (`ENABLE`/`FORCE RLS`, composite FK to `processing_requests`, retention `expires_at`). `resumeAuthorizedCortexGraph()` verifies ownership/status/expiry **before** touching `PostgresSaver`.

4. **PII-Scrubbed Tracing (`tracing.ts`):**
   - `scrubTracePayload()` recursively redacts sensitive key names, PEM blocks, bearer/API keys (`vajra_*`, `lsv2_*`), compact JWS tokens, and `@vajra/pii-engine` spans (`[REDACTED_<ENTITY>]`), handling circular references safely.
   - `createLangSmithCompatibleTracer()` is strictly opt-in, scrubs **before** JSON serialization, and swallows transport errors so telemetry outages never disrupt Warden enforcement.

5. **Sentinel Integration (`apps/api/src/app.ts`):**
   - Optional `SentinelCortexOptions` runs strictly when `decision.route === 'agentic_analysis' && decision.decision !== 'BLOCK'`, tightening monotonically and failing closed on exceptions.
   - Phase 4 enforces [ADR-0006](0006-signed-approval-resume-protocol.md) via scoped API keys (`approvals:read`, `approvals:decide`) separated from `chat:complete`-only keys until Phase 7 OIDC RBAC sessions arrive.

## Consequences

- **Positive:** Parallel read-only agent analysis, verified Lexicon citations, zero cross-tenant checkpoint access, deterministic fail-closed fault handling, PII-scrubbed optional tracing, and end-to-end single-use Ed25519 approval resumption are all verified locally and in Testcontainers.
- **Trade-offs & Known Limitations:**
  - `createDeterministicCortexAdapter()` validates orchestration and consent-aware tightening — not live LLM semantic reasoning; simulated token counts (`304`/case) are budget counters, not billed provider tokens.
  - `012_phase4_checkpoint_schema.sql` currently grants `USAGE, CREATE` on `langgraph_checkpoint` to `checkpoint_runtime`; removing `CREATE` from `012` is a straightforward follow-up now that `setupCortexCheckpointTables()` runs via admin.
  - `apps/api/src/server.ts` does not yet wire Cortex, approval Ed25519 keys, or Postgres consent lookups from env by default (approval resume fails closed `503` until configured).
