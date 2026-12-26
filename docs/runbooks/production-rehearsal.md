# Production rehearsal

Use an isolated staging account and synthetic traffic. The local test results in [the release review](../benchmark-reports/launch-2026-12-26/README.md) cover code paths. They cannot verify a deployed replica, IAM policy, workload key or backup. Keep the gateway in masking mode, leave live Cortex off and avoid connecting real tenant traffic during this exercise.

## Database first

1. Restore a recent backup to a separate database. Record the restore point and duration. Check old and current application revisions against that copy. Keep migration credentials out of the API and worker.
2. Review SQL 019 through 022. Run `npm run db:migrate` with staging admin and migration-owner connections. Run it again and check for zero new changes. Run `npm run test:integration -- --maxWorkers=2` separately for an isolated fresh install.
3. Connect the API using `app_runtime`. Verify `SELECT ready FROM public.vajra_gateway_schema_ready` returns true. Verify the role lacks direct access to `vajra_quota_windows`. A runtime database with missing grants or migrations cannot serve shared quotas. Roll back the application revision if necessary and retain the additive migration.
4. The API checks readiness at `/health/ready`. Require 200 before routing requests. Database readiness checks the runtime role and migration records. Staging and production also check signing, principal references and anchor configuration. Liveness alone indicates that the process responds.

## Quota and outage drill

Use identical environment settings on every API replica sharing a database. Configure `RATE_LIMIT_TENANT_MAX_REQUESTS`, `RATE_LIMIT_API_KEY_MAX_REQUESTS` and `RATE_LIMIT_WINDOW_MS`. Configure `GROQ_MAX_RPM` or `GEMINI_MAX_RPM` per enabled vendor, using the applicable account limit with headroom. Without an explicit vendor setting, a high technical ceiling of one million attempts per minute applies. The vendor's own account quota is still required.

- Postgres records one fixed window per hashed tenant ID, hashed key ID and provider. A key reservation precedes tenant admission, so a denied key cannot consume other keys' tenant capacity. A database outage returns 503 before dispatch. A quota rejection returns 429 with retry timing. IP and concurrency limits remain per process. Fixed windows can burst across boundaries.
- Chat, agent calls, repairs and permitted fallback share the vendor counter. The quota is conservative because a reservation can precede cancellation. A provider 429 pauses its bucket, using Retry-After when available, up to one hour. Individual process cooldowns may last longer. Avoid sharing a database between independent customer deployments with separate provider credentials.
- Drive two staging replicas against a recording upstream. Check aggregate attempts, in-flight saturation, denied-key isolation, provider cooldown and recovery. Halt on unauthorized dispatch or marked egress. Measure p95 latency and review queue age before raising limits. Local two-pool contention tests do not measure deployed throughput.
- Observe table growth over time. Retired keys leave one bounded counter row per historic key. Use an owner-managed maintenance job to purge long-expired rows in batches, outside the request path.

The counter uses [PostgreSQL atomic upserts](https://www.postgresql.org/docs/17/sql-insert.html) and an [explicit function search path](https://www.postgresql.org/docs/17/sql-createfunction.html). Retry timing follows [HTTP Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after).

## Ledger deployment

Provision an independently administered general-purpose S3 bucket with Object Lock and versioning. Choose the retention period with the data owner. Compliance retention can prevent early deletion, including by administrators. Test in a dedicated nonproduction bucket with an approved retention period. See [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-overview.html).

Set all four `LEDGER_S3_*` settings in [.env.example](../../.env.example) on the API and worker. Supply the bucket owner's 12-digit AWS account ID. Use separate workload identities. Restrict access to the intended bucket and `vajra/anchors/v1/` prefix. Both roles need bucket Object Lock configuration access and read access to retained versions and retention metadata. The worker also needs conditional object writes, retention and current-version reads for recovery. The API should have no write permission. Deny deletes and unrestricted overwrites by the workloads. Verify identity and bucket policy independently.

1. Provide only public verification keys to the API through `LEDGER_PUBLIC_KEYS_JSON`. Configure the worker with the same public ring, `WORKER_LEDGER_SIGNING_KEY_ID`, the matching secret-managed Ed25519 PEM, `WORKER_DATABASE_URL` and `WORKER_TENANT_IDS`. Omit `WORKER_ANCHOR_DIR` in deployed environments. The local filesystem is a development adapter.
2. The worker checks storage before registering a queue consumer. It uses [conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html) with compliance retention and reads back the exact version before persisting its receipt. The stored payload contains signed batch metadata and the tenant UUID. No message text belongs in that payload. A retry can recover an identical retained object after a database failure. Divergent contents or an unverified retention period stop the cycle.
3. Send a synthetic request and wait through an anchor interval. Confirm a nonzero verified anchor count and both signature and external checks at `GET /v1/ledger/verify`. Inspect the [object version and retention metadata](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) independently. Rehearse a worker restart during a deletion and confirm exactly one terminal outcome. An empty ledger cannot prove the storage path works.
4. Preserve historical public keys. Publish the next key to verifiers before switching signers. Test approval resume, expiry, revocation and replay on both replicas. Old local-file URIs cannot be resolved by the S3 adapter. Plan and verify historical evidence migration before switching stores. Increasing the configured retention minimum can invalidate earlier receipts until those versions are extended by the storage administrator.
5. Alert on failed anchor cycles, growing unanchored event counts and retention expiry. Pause rollout if any check fails. Runtime flags cannot prove independent bucket administration. No real AWS permissions or retention changes were exercised by the local suite.

## Release decision

Run `npm run baseline:verify`, `npm run eval:pii:v4`, `npm run eval:risk`, `npm run eval:cortex:deterministic` and `npm run eval:cortex:replay` after building. Archive concrete outcomes with the revision. Authorize and budget a separate live evaluation only after the quota drill. Use new independently labeled cases, equal provider capacity and balanced execution order. Compare successful matches per submitted case, under-restrictions, review burden, latency and cost against the cheaper local route. If quality declines, restore `CORTEX_MODE=local` and restart the replicas. Main chat still uses the configured provider.
