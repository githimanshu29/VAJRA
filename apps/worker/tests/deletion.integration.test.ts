import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  bootstrapDatabase,
  createPostgresDeletionRepository,
  deriveDataPrincipalRef,
  readPhase1SqlFile,
  withTenantTransaction,
} from '@vajra/database';
import { createPostgresLedgerRepository, verifyLedgerIntegrity } from '@vajra/ledger';
import {
  createPgBossDeletionQueue,
  drainTenantOutboxBatch,
  executeDeletionSaga,
} from '@vajra/worker';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';
const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const APP_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const KEY_A = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_B = 'bbbb2222-2222-4222-8222-222222222222';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

describe('Phase 7 Deletion Saga, Outbox, pg-boss v12, and FORCE RLS integration (Testcontainers)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  let workerPool: pg.Pool;
  let baseUri = '';

  beforeAll(async () => {
    container = await new PostgreSqlContainer(PGVECTOR_IMAGE).start();
    cleanupTasks.push(() => container.stop());
    baseUri = container.getConnectionUri();
    const migPw = crypto.randomBytes(16).toString('hex');
    const appPw = crypto.randomBytes(16).toString('hex');
    const wrkPw = crypto.randomBytes(16).toString('hex');

    adminPool = new Pool({ connectionString: baseUri, max: 2 });
    cleanupTasks.push(() => adminPool.end());

    await adminPool.query(await readPhase1SqlFile('000_extensions.sql'));
    await adminPool.query(await readPhase1SqlFile('001_roles.sql'));
    await adminPool.query(`ALTER ROLE migration_owner WITH LOGIN PASSWORD '${migPw}';`);
    await adminPool.query(`ALTER ROLE app_runtime WITH LOGIN PASSWORD '${appPw}';`);
    await adminPool.query(`ALTER ROLE worker_runtime WITH LOGIN PASSWORD '${wrkPw}';`);

    migrationPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'migration_owner', migPw),
      max: 1,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'dl-a', 'DL A'), ($2, 'dl-b', 'DL B');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug) VALUES ($1, $3, 'A', 'a'), ($2, $4, 'B', 'b');`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.api_keys (id, tenant_id, application_id, key_prefix, key_hash, label, scopes) VALUES
        ($1, $3, $5, 'vajra_dl_pref_a', '$argon2id$fake_a', 'A', ARRAY['deletions:write','deletions:read']),
        ($2, $4, $6, 'vajra_dl_pref_b', '$argon2id$fake_b', 'B', ARRAY['deletions:write','deletions:read']);`,
      [KEY_A, KEY_B, TENANT_A, TENANT_B, APP_A, APP_B],
    );

    appPool = new Pool({ connectionString: buildRoleUri(baseUri, 'app_runtime', appPw), max: 2 });
    workerPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'worker_runtime', wrkPw),
      max: 2,
    });
    cleanupTasks.push(() => appPool.end());
    cleanupTasks.push(() => workerPool.end());
  });

  afterAll(async () => {
    while (cleanupTasks.length > 0) {
      const fn = cleanupTasks.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('enforces RLS/constraints, drains outbox into pg-boss v12, anonymizes requests, deletes consents, and keeps replay idempotent', async () => {
    const secret = crypto.randomBytes(32);
    const refA = deriveDataPrincipalRef(TENANT_A, 'cust-123', secret);
    const refB = deriveDataPrincipalRef(TENANT_B, 'cust-123', secret);

    await adminPool.query(
      `INSERT INTO public.processing_requests (tenant_id, application_id, api_key_id, correlation_id, status, model, data_principal_ref) VALUES
        ($1, $3, $5, 'c1', 'completed', 'm', $7),
        ($2, $4, $6, 'c2', 'completed', 'm', $8);`,
      [TENANT_A, TENANT_B, APP_A, APP_B, KEY_A, KEY_B, refA, refB],
    );
    await adminPool.query(
      `INSERT INTO public.consent_records (tenant_id, subject_ref, purpose, status, source) VALUES
        ($1, $3, 'kyc', 'granted', 'seed'),
        ($2, $4, 'kyc', 'granted', 'seed');`,
      [TENANT_A, TENANT_B, refA, refB],
    );

    // DB CHECK blocks claiming unverified provider-side deletion (23514).
    await expect(
      adminPool.query(
        `INSERT INTO public.deletion_jobs (tenant_id, application_id, requested_by_api_key_id, correlation_id, idempotency_key, data_principal_ref, provider_deletion_claimed)
         VALUES ($1, $2, $3, 'bad', 'bad-key', $4, true);`,
        [TENANT_A, APP_A, KEY_A, refA],
      ),
    ).rejects.toMatchObject({ code: '23514' });

    const appDeletions = createPostgresDeletionRepository(appPool);
    const workerDeletions = createPostgresDeletionRepository(workerPool);
    const appLedger = createPostgresLedgerRepository(appPool);

    const created = await appDeletions.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'del-corr-1',
      traceId: 'd'.repeat(32),
      idempotencyKey: 'del-idem-1',
      dataPrincipalRef: refA,
      reasonCode: 'data_principal_erasure',
    });
    expect(created.created).toBe(true);
    if (!created.created) return;

    // Cross-tenant isolation: Tenant B cannot see Tenant A's deletion job.
    expect(await appDeletions.getDeletionJobById(TENANT_B, created.job.id)).toBeNull();

    // app_runtime cannot mutate step_results or DELETE jobs (42501).
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.deletion_jobs SET step_results = '{}'::jsonb;"),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('DELETE FROM public.deletion_jobs;'),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Real pg-boss v12 queue + outbox drain!
    const pgBossQueue = await createPgBossDeletionQueue({
      connectionString: baseUri,
      schema: 'pgboss_test',
    });
    try {
      const drained = await drainTenantOutboxBatch({
        tenantId: TENANT_A,
        deletionRepository: workerDeletions,
        queue: pgBossQueue.queue,
      });
      expect(drained).toEqual({ scanned: 1, dispatched: 1, failed: 0 });
    } finally {
      await pgBossQueue.stop();
    }

    // Execute worker erasure saga (Tenant A only!).
    const executed = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: workerDeletions,
      ledgerRepository: appLedger,
    });
    expect(executed.job.status).toBe('completed');
    expect(executed.job.stepResults['anonymize_processing_requests']?.affectedCount).toBe(1);
    expect(executed.job.stepResults['delete_consent_records']?.affectedCount).toBe(1);

    // Verify Tenant A anonymized/erased AND Tenant B completely untouched!
    const reqCheck = await adminPool.query<{
      tenant_id: string;
      data_principal_ref: string | null;
    }>('SELECT tenant_id, data_principal_ref FROM public.processing_requests;');
    expect(reqCheck.rows.find((r) => r.tenant_id === TENANT_A)?.data_principal_ref).toBeNull();
    expect(reqCheck.rows.find((r) => r.tenant_id === TENANT_B)?.data_principal_ref).toBe(refB);

    const consentCheck = await adminPool.query<{ tenant_id: string }>(
      'SELECT tenant_id FROM public.consent_records;',
    );
    expect(consentCheck.rows.map((r) => r.tenant_id)).toEqual([TENANT_B]);

    // Replay is a strict no-op.
    const replay = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: workerDeletions,
    });
    expect(replay.replayedNoOp).toBe(true);

    const ledgerCheck = await verifyLedgerIntegrity({
      events: await appLedger.listAllEvents(TENANT_A),
      anchors: [],
    });
    expect(ledgerCheck.intact).toBe(true);
    expect(ledgerCheck.verifiedEventCount).toBe(1);
  });
});
