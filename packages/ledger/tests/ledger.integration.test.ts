import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bootstrapDatabase, readPhase1SqlFile, withTenantTransaction } from '@vajra/database';
import {
  anchorTenantLedgerBatch,
  createInMemoryWormAnchorSink,
  createLedgerRootSigner,
  createLedgerRootVerifier,
  createPostgresLedgerRepository,
  verifyLedgerIntegrity,
} from '@vajra/ledger';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';
const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

describe('Phase 6 Ledger PostgreSQL FORCE RLS, concurrency, and tamper detection (Testcontainers)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  let workerPool: pg.Pool;

  beforeAll(async () => {
    container = await new PostgreSqlContainer(PGVECTOR_IMAGE).start();
    cleanupTasks.push(() => container.stop());
    const baseUri = container.getConnectionUri();
    const migrationPassword = crypto.randomBytes(16).toString('hex');
    const appPassword = crypto.randomBytes(16).toString('hex');
    const workerPassword = crypto.randomBytes(16).toString('hex');

    adminPool = new Pool({ connectionString: baseUri, max: 2 });
    cleanupTasks.push(() => adminPool.end());

    await adminPool.query(await readPhase1SqlFile('000_extensions.sql'));
    await adminPool.query(await readPhase1SqlFile('001_roles.sql'));
    await adminPool.query(`ALTER ROLE migration_owner WITH LOGIN PASSWORD '${migrationPassword}';`);
    await adminPool.query(`ALTER ROLE app_runtime WITH LOGIN PASSWORD '${appPassword}';`);
    await adminPool.query(`ALTER ROLE worker_runtime WITH LOGIN PASSWORD '${workerPassword}';`);

    migrationPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'migration_owner', migrationPassword),
      max: 1,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'lg-a', 'LG A'), ($2, 'lg-b', 'LG B');`,
      [TENANT_A, TENANT_B],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 4,
    });
    cleanupTasks.push(() => appPool.end());

    workerPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'worker_runtime', workerPassword),
      max: 2,
    });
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

  it('serializes parallel appends, isolates tenants, blocks runtime writes/deletes, and detects admin tampering', async () => {
    const appLedger = createPostgresLedgerRepository(appPool);
    const workerLedger = createPostgresLedgerRepository(workerPool);
    const sink = createInMemoryWormAnchorSink();
    const pair = crypto.generateKeyPairSync('ed25519');
    const signer = createLedgerRootSigner({
      keyId: 'ext-k1',
      privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    const verifier = createLedgerRootVerifier({
      publicKeysByKeyId: {
        'ext-k1': pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      },
    });

    // 1. Concurrent appends for Tenant A strictly serialize via advisory lock.
    await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        appLedger.appendEvent({
          tenantId: TENANT_A,
          correlationId: `corr-${String(i)}`,
          eventType: 'request.completed',
          outcome: 'ok',
          actorType: 'api_key',
          policyVersion: 'v1',
          detectorVersion: '0.4.0',
        }),
      ),
    );
    await appLedger.appendEvent({
      tenantId: TENANT_B,
      correlationId: 'corr-b-1',
      eventType: 'warden.blocked',
      outcome: 'BLOCK',
      actorType: 'api_key',
      policyVersion: 'v1',
    });

    // Cross-tenant isolation.
    const aEvents = await appLedger.listAllEvents(TENANT_A);
    const bEvents = await appLedger.listAllEvents(TENANT_B);
    expect(aEvents).toHaveLength(6);
    expect(aEvents.map((e) => e.seqNum)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(bEvents).toHaveLength(1);
    expect(bEvents[0]?.tenantId).toBe(TENANT_B);

    // 2. worker_runtime signs & anchors externally; app_runtime cannot forge anchors or mutate events.
    await anchorTenantLedgerBatch({
      tenantId: TENANT_A,
      fromSeq: 1,
      toSeq: 6,
      readRepository: workerLedger,
      writeRepository: workerLedger,
      signer,
      anchorSink: sink,
    });

    // 2b. worker_runtime may append ONLY actor_type='worker' events (never forge api_key/member, never UPDATE/DELETE).
    await expect(
      workerLedger.appendEvent({
        tenantId: TENANT_A,
        correlationId: 'corr-worker-forged',
        eventType: 'request.completed',
        outcome: 'ok',
        actorType: 'api_key',
      }),
    ).rejects.toMatchObject({ cause: { code: '42501' } });
    await workerLedger.appendEvent({
      tenantId: TENANT_A,
      correlationId: 'corr-worker-ok',
      eventType: 'deletion.completed',
      outcome: 'completed',
      actorType: 'worker',
    });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.ledger_events SET outcome = 'tampered' WHERE seq_num = 1;"),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('DELETE FROM public.ledger_events WHERE seq_num = 1;'),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `INSERT INTO public.ledger_anchors (tenant_id, from_seq, to_seq, event_count, merkle_root, last_event_hash, signing_key_id, signature, external_anchor_uri, anchor_receipt_hash)
           VALUES ($1, 1, 1, 1, $2, $2, 'forged', 'sig', 'worm://fake', $2);`,
          [TENANT_A, 'a'.repeat(64)],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Clean verify passes.
    const verifiedOk = await verifyLedgerIntegrity({
      events: await appLedger.listAllEvents(TENANT_A),
      anchors: await appLedger.listAnchors(TENANT_A),
      rootVerifier: verifier,
      anchorSink: sink,
    });
    expect(verifiedOk.intact).toBe(true);
    expect(verifiedOk.verifiedEventCount).toBe(7);
    expect(verifiedOk.verifiedAnchorCount).toBe(1);

    // 3. Simulate privileged DB admin tampering with row seq_num = 3.
    await adminPool.query(
      "UPDATE public.ledger_events SET outcome = 'admin_tampered' WHERE tenant_id = $1 AND seq_num = 3;",
      [TENANT_A],
    );
    const detected = await verifyLedgerIntegrity({
      events: await appLedger.listAllEvents(TENANT_A),
      anchors: await appLedger.listAnchors(TENANT_A),
      rootVerifier: verifier,
      anchorSink: sink,
    });
    expect(detected.intact).toBe(false);
    expect(detected.status).toBe('tampered');
    expect(detected.firstViolation?.code).toBe('event_hash_mismatch');
    expect(detected.firstViolation?.seqNum).toBe(3);
  });
});
