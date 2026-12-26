# VAJRA

**Does an AI drafting an appointment reply need the patient's phone number?**

VAJRA is a privacy gateway for applications that use language models. It checks which provider an application may use, masks supported Indian identifiers, pauses uncertain requests for review and checks the provider's reply. Operators can trace a decision back to the rules that triggered it.

[Try the demo](#try-the-demo) · [See the evidence](#what-the-tests-show) · [Run the gateway](#run-the-gateway-and-console) · [API reference](docs/api/openapi.json) · [Release review](docs/benchmark-reports/launch-2026-12-26/README.md)

![VAJRA's browser demo showing a phone number masked on the appointment request receipt](docs/vajra-ui/press-story-1366.png)

## Try the demo

Use Node.js 22.13 or newer and npm 10 or newer. The public demo needs no database, account or model key.

```sh
npm ci
npm run dev:web
```

Open [the local story](http://127.0.0.1:3001/story) and select **View rules**. The browser runs the detector, policy rules and masking code on a single message. Try the four built-in examples in order.

| Try                              | Decision        | What changes                                                            |
| -------------------------------- | --------------- | ----------------------------------------------------------------------- |
| Phone number · `९८७६५४३२१०`      | Mask            | The draft becomes `Move my visit to Friday. Call [REDACTED_IN_PHONE].`  |
| Change two digits · `९८७65४३२१०` | Hold for review | The digits have the same value. Mixing scripts triggers an extra check. |
| Try an Aadhaar number            | Block           | A confirmed, checksum-valid Aadhaar match stops the entire request.     |
| Try a name                       | Allow unchanged | The example name gets through. This exposes a real detection gap.       |

Scroll down to compare agent results, edit one entry in the simulated ledger and walk through an example erasure. These public controls create no approval, chat request or deletion job. [Phone layout](docs/vajra-ui/press-story-390.png) · [Operator desk](docs/vajra-ui/press-desk-1366.png) · [Demo walkthrough](docs/vajra-ui/START.md)

## How the gateway protects an application

The application's backend sends messages to `POST /v1/chat/completions` using a scoped API key. VAJRA supports a non-streaming subset of the OpenAI chat API. The gateway sees the original text. Only traffic routed through it receives these checks.

1. **Check permissions.** Verify the caller, organization, declared purpose and provider policy. A backup provider must also be authorized.
2. **Inspect the message.** Look for phone numbers, email, Aadhaar, PAN, GSTIN, bank accounts, IFSC codes and UPI IDs. The scanner handles several writing systems and can check fragments across nearby messages within one request.
3. **Decide what may leave.** Local rules set the minimum restriction. Selected requests receive extra review. A block stops the chat call. A hold returns HTTP `202` and a request ID for an authorized reviewer.
4. **Check the actual outgoing text.** Apply masking where required, scan again and persist the decision before contacting the chat provider. An approved request must still pass these checks.
5. **Inspect the reply.** Mask or withhold sensitive output before returning it. Record the outcome for investigation.

```text
ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
```

Agents can only move a decision toward stricter protection. The [decision function](packages/warden/src/lattice.ts) enforces that order. [Approval grants](docs/adr/0006-signed-approval-resume-protocol.md) are signed, time-limited and single-use.

## What the tests show

The [26 December 2026 release review](docs/benchmark-reports/launch-2026-12-26/README.md) separates gateway tests, local simulations and live model calls. These results describe synthetic test cases. They cannot establish production accuracy.

| Check                                                                           | Recorded result                                                                                                                                            |
| ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Gateway delivery](docs/benchmark-reports/launch-2026-12-26/gateway-after.json) | 326 of 327 supported cases fell within their expected decision range. A recording provider received zero marked values. One harmless part code was masked. |
| [Browser and server parity](scripts/engine-parity.mjs)                          | 1,092 messages agreed on decisions, findings, rule IDs, masked text, engine version and obfuscation flags.                                                 |
| Automated tests                                                                 | 301 unit and property tests and 24 PostgreSQL integration tests passed.                                                                                    |
| [Browser layout checks](scripts/press-check.mjs)                                | Eight routes passed at seven widths. Console responses used test fixtures.                                                                                 |

The [earlier detector](docs/benchmark-reports/launch-2026-12-26/gateway-before.json) missed a reversed PAN. That case informed the fix, so the updated split is now a regression test. The 327-case denominator excludes nine nested-encoding examples and six separate-conversation probes.

### Do four agents improve the decision?

**Rules matched the most targets in the latest live comparison.** On eligible requests the classifier, policy analyst and risk assessor run in parallel. A fourth role recommends the next action. The [coordinator](packages/cortex/src/coordinator.ts) checks tool permissions, citations, response structure and spending limits.

| Approach               | Matched target | Matched without execution failure | Failed reviews | Too lenient | Too strict |
| ---------------------- | -------------: | --------------------------------: | -------------: | ----------: | ---------: |
| Base rules             |          17/20 |                             17/20 |              0 |           3 |          0 |
| One live risk reviewer |          13/20 |                             13/20 |              0 |           0 |          7 |
| Four live roles        |           7/20 |                              2/20 |             18 |           2 |         11 |

In the [live run](docs/benchmark-reports/launch-2026-12-26/live.json), the provider rate-limited 53 of 82 attempts. The single reviewer went first and shared quota with the four roles. Five four-role matches came from protective fallbacks. Usage was incomplete and dollar costs remain unknown. An [earlier paced run](docs/benchmark-reports/cortex/task4-live-paced-groq-gemini-run-2026-12-22.md) used a different provider configuration.

The [updated local simulation](docs/benchmark-reports/launch-2026-12-26/local-after.json) stopped two risky requests before review. It ran five full reviews instead of seven and matched all 20 targets. The [18-case calibration check](docs/benchmark-reports/launch-2026-12-26/risk-calibration.json) scored risk and remediation separately. Neither exercise measured a live accuracy improvement.

**Keep `CORTEX_MODE=local` for now.** Local review uses code and makes no reviewer model calls. The main chat request can still reach an authorized provider. The [downloadable evidence](http://127.0.0.1:3001/evidence.json) contains fixed reports and no current workspace traffic.

## Run the gateway and console

Use an isolated development database with PostgreSQL and pgvector. Review [the environment template](.env.example) and [database setup and deployment checks](docs/runbooks/production-rehearsal.md) before using a shared database.

1. Configure the root `.env` with separate admin, migration-owner and runtime database connections. Provision login access for `migration_owner` and `app_runtime`. Configure an allowed chat provider for live messages. Sending messages can incur provider charges.
2. Run `npm run build`. On the intended development database run `npm run db:bootstrap`, then `npm run db:seed:dev` for a local tenant, app and scoped key. Save the generated key securely. The seed command is for development only.
3. In `apps/web/.env.local`, set `SENTINEL_BASE_URL` to the API address, `VAJRA_API_KEY` to the scoped key, `DASHBOARD_SESSION_SECRET` to a random secret of at least 32 characters and `DASHBOARD_USERS_JSON` to the [operator accounts](apps/web/src/lib/auth.ts). Use the seeded tenant ID and scrypt password hashes. Keep all four settings server-side.
4. Start each required process in its own terminal from the repository root.

| Service | Command after building                                         | Check                                                                                                                                                                        |
| ------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Gateway | `npm run start --workspace=@vajra/api`                         | `GET /health/live` checks the process. `GET /health/ready` must return 200 before serving traffic.                                                                           |
| Console | `npm run start --workspace=@vajra/web -- --hostname 127.0.0.1` | Open [operator sign-in](http://127.0.0.1:3001/login). The public endpoint [gateway health](http://127.0.0.1:3001/api/vajra/health) shows the web server's view of readiness. |
| Worker  | `npm run start --workspace=@vajra/worker`                      | Configure the worker database, tenant IDs and signing settings for background deletion and signed ledger batches.                                                            |

**If the UI opens but the gateway is unavailable**, match `SENTINEL_BASE_URL` to `HOST` and `PORT`. The template uses `http://127.0.0.1:3000`. A gateway on port 3002 needs `http://127.0.0.1:3002`. For a failing database check, verify the runtime role and migration history through `022_gateway_quotas.sql`. An installation at 018 still needs migrations 019–022. Follow the [rehearsal guide](docs/runbooks/production-rehearsal.md) before changing a deployed database.

### Operator workflow

| Screen       | What to verify                                                                                                              |
| ------------ | --------------------------------------------------------------------------------------------------------------------------- |
| Request desk | Compare the local preview with the live status, redaction flags, provider and request ID.                                   |
| Approvals    | Look up a held ID. Reviewers and admins can reject it or issue a single-use grant for the matching request.                 |
| Ledger       | Inspect events, compare linked hashes and verify the chain. Check the signature and external storage indicators separately. |
| Erasure      | Track an internal deletion job by ID. Completion cannot confirm deletion at another service.                                |
| Providers    | Inspect authorized models and cooldowns. The API enforces provider policy even when a user requests another provider.       |
| Benchmarks   | Read saved experiments, detection limits and dataset fingerprints.                                                          |

[Dashboard permissions](docs/adr/0013-dashboard-bff-auth-rbac-and-csrf.md) · [TypeScript client](packages/sdk/src/client.ts) · [HTTP routes](docs/api/openapi.json)

## Verify locally

Run these checks after `npm ci` and `npm run build`. The integration suite needs Docker. The offline comparisons use local rules or saved fixtures.

```sh
npm run lint
npm run typecheck
npm test
npm run test:integration -- --maxWorkers=2
npm run baseline:verify
npm run eval:smoke
npm run eval:pii:v4
npm run eval:risk
npm run eval:cortex:deterministic
npm run eval:cortex:replay
npx tsx scripts/engine-parity.mjs
```

For browser checks, start the web app on port 3001, install Playwright Chromium with `npx playwright install chromium` if needed, then run `node scripts/press-check.mjs`. The [CI workflow](.github/workflows/ci.yml) also checks formatting, property tests, adversarial fixtures and dependencies. Live evaluation is opt-in and may cost money.

## Project status & known limitations

VAJRA is a technical prototype for privacy controls in AI applications. It has no legal compliance certification. **Hold production traffic** until the [release checks](docs/runbooks/production-rehearsal.md) are complete.

- Names, addresses, some regional number words and nested encodings can slip through. A second pass cannot recover a pattern the detector misses both times. See [known gaps](docs/security/known-gaps.json).
- Input scanning does not provide a general defense against prompt injection. Consent lookup applies to eligible requests with the necessary context.
- PostgreSQL shares tenant, API-key and provider counters and provider rate-limit pauses. IP limits, concurrency and optional authentication caches remain per process. Test several replicas under load.
- The ledger supports signed batches and version-specific S3 Object Lock verification. Tests used simulated storage. Verify independent permissions, retention and recovery in staging.
- Use masking until persistent encrypted token storage and managed keys are available. External review also needs fresh, independently labeled tests under comparable quotas.

## Engineering reference

The [HTTP gateway](apps/api/src/app.ts) uses the Cortex coordinator. The [checkpointed LangGraph implementation](packages/cortex/src/graph.ts) is a separate experiment. See the [architecture decision](docs/adr/0009-provider-governance-and-cortex-path.md), [evaluation cards](docs/eval-cards) and [launch manifest](docs/baselines/launch-2026-12-26.json).

<details>
<summary>Workspace map</summary>

| Location                                                                                 | Responsibility                                                              |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| [Web](apps/web)                                                                          | Next.js console, browser demo, server-side authentication and API proxy     |
| [Sentinel](apps/api)                                                                     | Express gateway, approval handling, quotas and chat provider routing        |
| [Auth](packages/auth) and [database](packages/database)                                  | Scoped API keys, grants, role-separated migrations and tenant isolation     |
| [PII engine](packages/pii-engine), [Warden](packages/warden) and [Vault](packages/vault) | Identifier detection, policy decisions, output checks and masking           |
| [Cortex](packages/cortex) and [Lexicon](packages/lexicon)                                | Review coordination, tool permissions, policy retrieval and citation checks |
| [Ledger](packages/ledger) and [worker](apps/worker)                                      | Chained events, signed batches, queue processing and erasure jobs           |
| [SDK](packages/sdk)                                                                      | TypeScript client and Express middleware                                    |
| [ShieldBench](packages/shieldbench) and [RedForge](packages/redforge)                    | Synthetic evaluations, regression checks and isolated adversarial tests     |

</details>

<details>
<summary>Configuration and database privileges</summary>

Use [the environment template](.env.example) for API defaults. The web server reads its credentials from `apps/web/.env.local`. Never prefix secrets with `NEXT_PUBLIC_`.

| Settings                                                                                   | Purpose                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `DATABASE_URL`, `ADMIN_DATABASE_URL`, `MIGRATION_DATABASE_URL`                             | Keep the application runtime, administrative tasks and schema changes under separate roles.                                                                                                                                                                  |
| `GOVERNANCE_ADMIN_DATABASE_URL`                                                            | Enables authorized provider policy and purpose updates through a restricted writer.                                                                                                                                                                          |
| `GROQ_API_KEY`, `GEMINI_API_KEY`, `LLM_DEFAULT_PROVIDER`                                   | Configure chat providers. Each application's allowlist limits routing and fallback.                                                                                                                                                                          |
| `GROQ_MAX_RPM`, `GEMINI_MAX_RPM`                                                           | Limit shared attempt rates per provider. Match ceilings to the actual provider plan.                                                                                                                                                                         |
| `CORTEX_MODE`, `CORTEX_MAX_COST_USD`                                                       | External review requires explicit live mode. A positive cost threshold requires both input and output rates. In-flight calls can exceed the threshold. See [budget semantics](docs/benchmark-reports/launch-2026-12-26/README.md#enforcement-and-operation). |
| `PRINCIPAL_REF_SECRET`                                                                     | Derive tenant-scoped references for subject-linked requests and erasure.                                                                                                                                                                                     |
| `APPROVAL_SIGNING_KEY_ID`, `APPROVAL_PRIVATE_KEY_PEM`, `APPROVAL_PUBLIC_KEYS_JSON`         | Sign single-use grants and verify them during key rotation.                                                                                                                                                                                                  |
| `WORKER_DATABASE_URL`, `WORKER_TENANT_IDS`                                                 | Run the outbox relay and erasure jobs for the configured organizations.                                                                                                                                                                                      |
| `WORKER_LEDGER_SIGNING_KEY_ID`, `WORKER_LEDGER_PRIVATE_KEY_PEM`, `LEDGER_PUBLIC_KEYS_JSON` | Keep the ledger signing key on the worker. Supply public verification keys to the API.                                                                                                                                                                       |
| `WORKER_ANCHOR_DIR`, `LEDGER_S3_*`                                                         | Use a local directory in development. Staging and production require the configured S3 retention settings. Follow the [storage checklist](docs/runbooks/production-rehearsal.md#ledger-deployment).                                                          |

### Database privileges after migrations 000–022

- `tenants`, `tenant_members`, `applications` (incl. `allowed_purposes`), `api_keys`, `consent_records`, **`provider_policies`**, and all 4 Lexicon tables: **`SELECT` only** for `app_runtime` (scoped by `FORCE RLS`).
- `governance_admin` (`020`/`021`): strictly tenant-scoped **`SELECT, INSERT, UPDATE`** (column-scoped) on `public.provider_policies` and **`SELECT, UPDATE (allowed_purposes, updated_at)`** on `public.applications` under `FORCE RLS`; zero access to `api_keys`, `consent_records`, `processing_requests`, `ledger_events`, `deletion_jobs`, or `langgraph_checkpoint`.
- `checkpoint_runtime` (`019`): ownership of `langgraph_checkpoint` moved to bootstrap/admin role so `checkpoint_runtime` holds strictly **`USAGE`** + table **`SELECT, INSERT, UPDATE, DELETE`** (zero `CREATE`, `DROP`, or `TRUNCATE`).
- `ledger_events`: **`SELECT, INSERT` only** for `app_runtime`; **`SELECT, INSERT` (strictly `actor_type = 'worker'`)** for `worker_runtime` (`017`, zero `UPDATE`/`DELETE`).
- `ledger_anchors`: **`SELECT` only** for `app_runtime`; **`SELECT, INSERT` only** for `worker_runtime` (zero `UPDATE`/`DELETE`; Ed25519 private keys sit outside PostgreSQL).
- `processing_requests`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, route, http_status, completed_at)` only**.
- `cortex_threads`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (status, updated_at, expires_at)` only**; internal LangGraph tables live in `langgraph_checkpoint` owned outside `app_runtime`.
- `approval_grants`: **`SELECT`, `INSERT`**, plus column-level **`UPDATE (state, consumed_at, consumed_by_request_id)` only**.
- `security_decisions`, `audit_events`: append-only **`SELECT`, `INSERT` only**.
- `vajra_schema_migrations`: inaccessible to `app_runtime`.
- `vajra_quota_windows` is unavailable to the application role directly. The gateway reserves slots through `vajra_take_slot` and checks `vajra_gateway_schema_ready`.

</details>

<details>
<summary>Historical verification and mutation testing from 22 December 2026</summary>

These measurements predate the browser redesign, detector update and shared quota migration. They describe an earlier revision. For the current release evidence see the [26 December report](docs/benchmark-reports/launch-2026-12-26/README.md).

### Verification on 22 December 2026

| Check                                                       | Status               | Measured Result                                                                                                                                                                                                                                                                                                                               |
| ----------------------------------------------------------- | -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Neon migrations (`000–018`; `019–021` pending apply)        | **PASS (`000–018`)** | `000–018` live on Neon; forward migrations `019–021` verified in Testcontainers and ready for `npm run db:migrate`.                                                                                                                                                                                                                           |
| Testcontainers integration (`npm run test:integration`)     | **PASS**             | `11/11` suites (`22/22` tests) pass against `pgvector/pgvector:0.8.7-pg17`, verifying `000–021` (`017` worker ledger append, `018` consent evidence & retention, `019` `checkpoint_runtime` DDL/`TRUNCATE` denial, `020–021` `governance_admin` `FORCE RLS`).                                                                                 |
| GitHub Actions CI (`08dc090` on `feature` & `main`)         | **PASS**             | All `6/6` check runs green (`verify`, `integration`, `secret-scan`).                                                                                                                                                                                                                                                                          |
| Playwright `/login` → `/desk` → **Sign out** E2E            | **PASS**             | Unauth `/desk` → `/login` (`401`), wrong pw denied, valid login → `/desk` (`200`), **Sign out** → `/login` (`401` on `/api/auth/me`). Caught & fixed `@next/env` `dotenv-expand` stripping `scrypt$` (`scrypt:` canonical) and stale pre-login `vajra-auth-me: null` cache.                                                                   |
| Lexicon hybrid RAG gate (`npm run eval:lexicon`)            | **PASS**             | `baselineGate.passed: true`, `0` violations, `0` cross-tenant/stale/unauthorized/forged leaks, `recallAt5 = 1`, `mrr = 0.9583`.                                                                                                                                                                                                               |
| Baseline manifest (`npm run baseline:verify`)               | **PASS**             | CRLF-safe SHA-256 verification passed across `9` frozen datasets, `6` baselines, and `12` eval cards.                                                                                                                                                                                                                                         |
| Live E2E (`@vajra/web` + Sentinel + Neon + Groq/Gemini)     | **PASS**             | `Invoice A18` (`200`, `groq`), `Devanagari` (`200`, `gemini`, redacted, no false `202`), `PAN` (`200`, `auto->groq`, redacted), `Aadhaar` (`403`, `0` egress), `ZWSP Obf` (`202` → preview `0` raw PAN leaks → Ed25519 mint → resend `200` `inputRedacted: true` → replay `409`, `0` egress), `Ledger /verify` (`intact: true`, `18` events). |
| Live Queue / Erasure / `@vajra/worker` E2E on Neon          | **PASS**             | `POST /api/vajra/deletions` → `202 queued` → outbox poll → `pg-boss` v12 → saga `completed` in ~`4s` (`providerDeletionClaimed: false`, `worker`-attributed `deletion.completed` recorded in `ledger_events`, Ledger `intact: true`).                                                                                                         |
| Live Toxiproxy (`2.11.0`) fault injection                   | **PASS**             | Baseline `200`, `reset_peer` → `503 auth_unavailable`, `3000ms` latency → `503 auth_unavailable`, recovery → `200` (`0` crashes, `0` raw leaks). Caught & fixed 2 real `pg` crash bugs (missing `pool.on('error')` in `client.ts` and `client.on('error')` in `tenant-context.ts`).                                                           |
| Live authenticated `k6` soak (`10` VUs, `20s`)              | **PASS**             | `326/326` (`100%`), `0.00%` failed, `652/652` checks (`status 200`, `X-Vajra-Input-Redacted: true`), `16.29 req/s`, `avg = 239.2 ms`, `p(95) = 365.36 ms`, `0` raw PAN leaks across `328` mock provider calls (real Argon2id + RLS + PII `v0.5.0` + Vault + Ledger).                                                                          |
| `k6` liveness load (`grafana/k6:latest`, `10` VUs, `15s`)   | **PASS**             | `701/701` (`100%`), `0.00%` failed, `46.36 req/s`, `p(95) = 32.63 ms` (`< 250 ms`).                                                                                                                                                                                                                                                           |
| Docker smoke builds (`Dockerfile.api`, `Dockerfile.worker`) | **PASS**             | Fixed both to run `npx tsc -b` (instead of root `npm run build`); `vajra-api:smoke` booted on `node:22-alpine` (`production`, non-root `vajra`, `/health/live` `200` in `2.4 ms`).                                                                                                                                                            |
| Full 14-module StrykerJS (`npm run test:mutation`)          | **PASS**             | **`84.11%` total / `85.95%` covered** (`1,779` killed, `63` timeout, `301` survived, `47` no cov across `2,190` mutants, `0` errors, `53m02s`; every module `>= 77.27%`, `thresholds.break: 75` unchanged).                                                                                                                                   |
| Secret scan (`gitleaks`, git history)                       | **PASS**             | `47` commits scanned (`3.04 MB`), `0` leaks found.                                                                                                                                                                                                                                                                                            |

### Full 14-Module StrykerJS Scores (Uninterrupted Run — 2026-12-22)

| Module                                        |      Total | Covered | Killed | Timeout | Survived | No Cov |
| --------------------------------------------- | ---------: | ------: | -----: | ------: | -------: | -----: |
| `packages/warden/src/deterministic-policy.ts` | **95.86%** |  95.86% |    162 |       0 |        7 |      0 |
| `packages/warden/src/lattice.ts`              | **94.59%** |  97.22% |     33 |       2 |        1 |      1 |
| `packages/shared-types/src/provider.ts`       | **92.26%** |  92.26% |    143 |       0 |       12 |      0 |
| `packages/ledger/src/merkle.ts`               | **88.64%** |  92.86% |     34 |       5 |        3 |      2 |
| `packages/vault/src/redactor.ts`              | **88.42%** |  89.36% |     84 |       0 |       10 |      1 |
| `packages/cortex/src/coordinator.ts`          | **87.79%** |  91.27% |    100 |      15 |       11 |      5 |
| `apps/worker/src/deletion-saga.ts`            | **86.96%** |  87.50% |    140 |       0 |       20 |      1 |
| `packages/pii-engine/src/validators.ts`       | **85.63%** |  90.30% |    147 |       2 |       16 |      9 |
| `packages/auth/src/approval-token.ts`         | **84.78%** |  87.31% |    117 |       0 |       17 |      4 |
| `packages/pii-engine/src/overlap.ts`          | **83.49%** |  85.05% |     86 |       5 |       16 |      2 |
| `packages/ledger/src/signing.ts`              | **81.82%** |  87.10% |     27 |       0 |        4 |      2 |
| `packages/cortex/src/graph.ts`                | **81.18%** |  86.61% |    207 |      13 |       34 |     17 |
| `packages/ledger/src/hash-chain.ts`           | **77.27%** |  77.27% |     34 |       0 |       10 |      0 |
| `packages/pii-engine/src/normalization.ts`    | **77.27%** |  77.64% |    465 |      21 |      140 |      3 |

> _Total:_ **`84.11%` total / `85.95%` covered** (`1,779` killed, `63` timeout, `301` survived, `47` no cov across `2,190` mutants; `0` errors; `53m02s`).

</details>

### Operations

- [Observability and service objectives](docs/observability/slos-and-langsmith-comparison.md) · [Grafana dashboard](docs/observability/grafana-vajra-dashboard.json)
- [Sensitive data incident](docs/runbooks/pii-egress-or-worker-incident.md) · [Provider outage](docs/runbooks/provider-failover-and-outage.md) · [Ledger integrity incident](docs/runbooks/ledger-tamper-response.md)
- [Previous detector audit](docs/benchmark-reports/audit-2026-12-24.md) · [Production rehearsal](docs/runbooks/production-rehearsal.md)
