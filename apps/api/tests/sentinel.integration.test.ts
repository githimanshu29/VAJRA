import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import type { Express } from 'express';
import pg from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import {
  createPostgresApiKeyLookupRepository,
  generateApiKey,
  hashApiKeySecret,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import {
  bootstrapDatabase,
  createPostgresProviderPolicyRepository,
  createPostgresSentinelRepository,
  readPhase1SqlFile,
} from '@vajra/database';
import {
  buildAllowedChatRequest,
  buildBlockedByMarkerChatRequest,
  createRecordingMockProvider,
  type RecordingMockProvider,
} from '@vajra/testkit';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const APP_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

describe('Sentinel end-to-end API + auth + RLS integration (Testcontainers)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  let mockProvider: RecordingMockProvider;
  let app: Express;

  const keyA = generateApiKey();
  const keyB = generateApiKey();

  beforeAll(async () => {
    container = await new PostgreSqlContainer(PGVECTOR_IMAGE).start();
    cleanupTasks.push(() => container.stop());
    const baseUri = container.getConnectionUri();
    const migrationPassword = crypto.randomBytes(16).toString('hex');
    const appPassword = crypto.randomBytes(16).toString('hex');

    adminPool = new Pool({ connectionString: baseUri, max: 2 });
    cleanupTasks.push(() => adminPool.end());

    await adminPool.query(await readPhase1SqlFile('000_extensions.sql'));
    await adminPool.query(await readPhase1SqlFile('001_roles.sql'));
    await adminPool.query(`ALTER ROLE migration_owner WITH LOGIN PASSWORD '${migrationPassword}';`);
    await adminPool.query(`ALTER ROLE app_runtime WITH LOGIN PASSWORD '${appPassword}';`);

    migrationPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'migration_owner', migrationPassword),
      max: 1,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES
        ($1, 'tenant-a', 'Tenant A'),
        ($2, 'tenant-b', 'Tenant B');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug, allowed_purposes) VALUES
        ($1, $3, 'App A', 'app-a', ARRAY['phase0_eval_allowed', 'phase0_eval_blocked_marker', 'phase0_eval_blocked_tag', 'phase0_eval_review']),
        ($2, $4, 'App B', 'app-b', ARRAY['phase0_eval_allowed', 'phase0_eval_blocked_marker', 'phase0_eval_blocked_tag', 'phase0_eval_review']);`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, allowed_fallback_providers, policy_version, enabled) VALUES
        ($1, $3, ARRAY['recording-mock-provider'], '{}'::text[], 'int-v1', true),
        ($2, $4, ARRAY['recording-mock-provider'], '{}'::text[], 'int-v1', true);`,
      [TENANT_A, TENANT_B, APP_A, APP_B],
    );

    const [hashA, hashB] = await Promise.all([
      hashApiKeySecret(keyA.keySecret),
      hashApiKeySecret(keyB.keySecret),
    ]);
    const fullScopes = ['chat:complete', 'requests:read', 'decisions:read', 'audit:read'];

    await adminPool.query(
      `INSERT INTO public.api_keys (tenant_id, application_id, key_prefix, key_hash, label, scopes)
       VALUES
         ($1, $2, $3, $4, 'Tenant A Full', $5),
         ($6, $7, $8, $9, 'Tenant B Full', $5);`,
      [TENANT_A, APP_A, keyA.keyPrefix, hashA, fullScopes, TENANT_B, APP_B, keyB.keyPrefix, hashB],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 2,
    });
    cleanupTasks.push(() => appPool.end());

    mockProvider = createRecordingMockProvider();
    app = createApp({
      logger: createLogger({ level: 'silent', service: 'sentinel-integration' }),
      provider: mockProvider,
      providerPolicies: createPostgresProviderPolicyRepository(appPool),
      auth: { repository: createPostgresApiKeyLookupRepository(appPool) },
      repository: createPostgresSentinelRepository(appPool),
      rateLimitMaxRequests: 100,
    });
  });

  afterAll(async () => {
    while (cleanupTasks.length > 0) {
      const cleanup = cleanupTasks.pop();
      if (cleanup !== undefined) {
        await cleanup();
      }
    }
  });

  it('persists allowed & blocked requests under RLS, enforces per-tenant idempotency, and isolates read endpoints', async () => {
    const promptCanary = 'SYNTHETIC_PROMPT_MUST_NOT_BE_PERSISTED_999';
    const sharedIdempotencyKey = 'idem-shared-001';

    // 1. Tenant A allowed request succeeds and forwards once to mock provider.
    const allowedA = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyA.plaintextKey}`)
      .set('idempotency-key', sharedIdempotencyKey)
      .send(buildAllowedChatRequest(promptCanary));

    expect(allowedA.status).toBe(200);
    const requestIdA = allowedA.headers['x-vajra-request-id'];
    const decisionIdA = allowedA.headers['x-vajra-decision-id'];
    expect(typeof requestIdA).toBe('string');
    expect(typeof decisionIdA).toBe('string');
    expect(mockProvider.getCallCount()).toBe(1);

    // 2. Identical Idempotency-Key + identical payload (different JSON key order) replays 200 without provider call.
    const replayA = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyA.plaintextKey}`)
      .set('idempotency-key', sharedIdempotencyKey)
      .send({
        metadata: { purpose: 'phase0_eval_allowed' },
        messages: [{ content: promptCanary, role: 'user' }],
        model: 'synthetic-eval-model-v1',
      });
    expect(replayA.status).toBe(200);
    expect(replayA.headers['x-idempotency-replayed']).toBe('true');
    expect(replayA.body.idempotentReplay).toBe(true);
    expect(replayA.body.request.id).toBe(requestIdA);
    expect(replayA.body.request.status).toBe('completed');
    expect(JSON.stringify(replayA.body)).not.toContain(promptCanary);
    expect(mockProvider.getCallCount()).toBe(1);

    // 2b. Same Idempotency-Key + different payload returns 409 conflict without hitting provider.
    const duplicateA = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyA.plaintextKey}`)
      .set('idempotency-key', sharedIdempotencyKey)
      .send(buildAllowedChatRequest('Should conflict'));
    expect(duplicateA.status).toBe(409);
    expect(duplicateA.body.error.code).toBe('idempotency_conflict');
    expect(mockProvider.getCallCount()).toBe(1);

    // 3. Tenant A blocked request returns 403 and makes 0 additional provider calls.
    const blockedA = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyA.plaintextKey}`)
      .send(buildBlockedByMarkerChatRequest());
    expect(blockedA.status).toBe(403);
    expect(mockProvider.getCallCount()).toBe(1);

    // 3b. Unregistered purpose rejected fail-closed with 403 and zero provider calls.
    const unregisteredPurpose = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyA.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Hello cleanly' }],
        metadata: { purpose: 'unregistered_integration_purpose' },
      });
    expect(unregisteredPurpose.status).toBe(403);
    expect(unregisteredPurpose.body.error.code).toBe('unregistered_purpose');
    expect(JSON.stringify(unregisteredPurpose.body)).not.toContain(
      'unregistered_integration_purpose',
    );
    expect(mockProvider.getCallCount()).toBe(1);

    // 4. Tenant A reads its own request, decision, and paginated audit events without raw prompt leakage.
    const reqA = await request(app)
      .get(`/v1/requests/${String(requestIdA)}`)
      .set('authorization', `Bearer ${keyA.plaintextKey}`);
    expect(reqA.status).toBe(200);
    expect(reqA.body.status).toBe('completed');
    expect(JSON.stringify(reqA.body)).not.toContain(promptCanary);

    const decA = await request(app)
      .get(`/v1/decisions/${String(decisionIdA)}`)
      .set('authorization', `Bearer ${keyA.plaintextKey}`);
    expect(decA.status).toBe(200);
    expect(decA.body.finalDecision).toBe('ALLOW_UNMODIFIED');

    const page1 = await request(app)
      .get('/v1/audit-events?limit=2')
      .set('authorization', `Bearer ${keyA.plaintextKey}`);
    expect(page1.status).toBe(200);
    expect(page1.body.items).toHaveLength(2);
    expect(typeof page1.body.nextCursor).toBe('string');
    expect(JSON.stringify(page1.body)).not.toContain(promptCanary);

    const page2 = await request(app)
      .get(`/v1/audit-events?limit=2&cursor=${encodeURIComponent(String(page1.body.nextCursor))}`)
      .set('authorization', `Bearer ${keyA.plaintextKey}`);
    expect(page2.status).toBe(200);
    expect(page2.body.items.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(page2.body)).not.toContain(promptCanary);

    // Verify invalid cursor returns 400.
    const badCursor = await request(app)
      .get('/v1/audit-events?cursor=not-valid-base64-json')
      .set('authorization', `Bearer ${keyA.plaintextKey}`);
    expect(badCursor.status).toBe(400);
    expect(badCursor.body.error.code).toBe('invalid_cursor');

    // 5. Cross-tenant isolation: Tenant B receives 404 on Tenant A IDs and 0 Tenant A audit events.
    const crossReq = await request(app)
      .get(`/v1/requests/${String(requestIdA)}`)
      .set('authorization', `Bearer ${keyB.plaintextKey}`);
    expect(crossReq.status).toBe(404);

    const crossDec = await request(app)
      .get(`/v1/decisions/${String(decisionIdA)}`)
      .set('authorization', `Bearer ${keyB.plaintextKey}`);
    expect(crossDec.status).toBe(404);

    const auditBBefore = await request(app)
      .get('/v1/audit-events')
      .set('authorization', `Bearer ${keyB.plaintextKey}`);
    expect(auditBBefore.status).toBe(200);
    expect(auditBBefore.body.items).toEqual([]);

    // 6. Tenant B can reuse the exact same Idempotency-Key string independently.
    const allowedB = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyB.plaintextKey}`)
      .set('idempotency-key', sharedIdempotencyKey)
      .send(buildAllowedChatRequest('Tenant B allowed'));
    expect(allowedB.status).toBe(200);
    expect(mockProvider.getCallCount()).toBe(2);

    // 7. Stuck-request reaper marks only stale Tenant A 'processing' rows as 504 failed
    //    and leaves Tenant B's stale rows and Tenant A's fresh rows untouched.
    const staleA = 'aaaa7777-7777-4777-8777-777777777777';
    const freshA = 'aaaa8888-8888-4888-8888-888888888888';
    const staleB = 'bbbb7777-7777-4777-8777-777777777777';
    const appKeyIds = await adminPool.query<{ id: string; tenant_id: string }>(
      'SELECT id, tenant_id FROM public.api_keys WHERE key_prefix = ANY($1::text[]);',
      [[keyA.keyPrefix, keyB.keyPrefix]],
    );
    const keyIdA = appKeyIds.rows.find((r) => r.tenant_id === TENANT_A)?.id ?? '';
    const keyIdB = appKeyIds.rows.find((r) => r.tenant_id === TENANT_B)?.id ?? '';

    await adminPool.query(
      `INSERT INTO public.processing_requests (id, tenant_id, application_id, api_key_id, correlation_id, status, model, created_at)
       VALUES
         ($1, $4, $6, $8, 'corr-stale-a', 'processing', 'synthetic-eval-model-v1', now() - interval '10 minutes'),
         ($2, $4, $6, $8, 'corr-fresh-a', 'processing', 'synthetic-eval-model-v1', now()),
         ($3, $5, $7, $9, 'corr-stale-b', 'processing', 'synthetic-eval-model-v1', now() - interval '10 minutes');`,
      [staleA, freshA, staleB, TENANT_A, TENANT_B, APP_A, APP_B, keyIdA, keyIdB],
    );

    const sentinelRepo = createPostgresSentinelRepository(appPool);
    const reaped = await sentinelRepo.reapStuckRequests({
      tenantId: TENANT_A,
      staleBefore: new Date(Date.now() - 5 * 60_000),
    });
    expect(reaped).toEqual({ reapedCount: 1, reapedRequestIds: [staleA] });

    const statuses = await adminPool.query<{
      id: string;
      status: string;
      http_status: number | null;
    }>(
      'SELECT id, status, http_status FROM public.processing_requests WHERE id = ANY($1::uuid[]);',
      [[staleA, freshA, staleB]],
    );
    const byId = new Map(statuses.rows.map((r) => [r.id, r]));
    expect(byId.get(staleA)).toMatchObject({ status: 'failed', http_status: 504 });
    expect(byId.get(freshA)).toMatchObject({ status: 'processing', http_status: null });
    expect(byId.get(staleB)).toMatchObject({ status: 'processing', http_status: null });

    const reapAudit = await adminPool.query<{ event_type: string; request_id: string }>(
      "SELECT event_type, request_id FROM public.audit_events WHERE event_type = 'request.reaped_stuck';",
    );
    expect(reapAudit.rows).toEqual([{ event_type: 'request.reaped_stuck', request_id: staleA }]);
  });
});
