import crypto from 'node:crypto';
import { PostgresSaver } from '@langchain/langgraph-checkpoint-postgres';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  CortexThreadAccessError,
  createCortexGraph,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  invokeAuthorizedCortexGraph,
  pruneExpiredCortexThreads,
  resumeAuthorizedCortexGraph,
  sanitizeCortexState,
  setupCortexCheckpointTables,
} from '@vajra/cortex';
import {
  bootstrapDatabase,
  createPostgresCortexThreadRepository,
  readPhase1SqlFile,
} from '@vajra/database';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const APP_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const KEY_A = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_B = 'bbbb2222-2222-4222-8222-222222222222';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';
const REQ_B = 'bbbb4444-4444-4444-8444-444444444444';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

describe('@vajra/cortex isolated PostgresSaver & cross-tenant thread protection', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  let checkpointPool: pg.Pool;
  let saver: PostgresSaver;

  beforeAll(async () => {
    container = await new PostgreSqlContainer(PGVECTOR_IMAGE).start();
    cleanupTasks.push(() => container.stop());
    const baseUri = container.getConnectionUri();
    const migrationPassword = crypto.randomBytes(16).toString('hex');
    const appPassword = crypto.randomBytes(16).toString('hex');
    const checkpointPassword = crypto.randomBytes(16).toString('hex');

    adminPool = new Pool({ connectionString: baseUri, max: 2 });
    cleanupTasks.push(() => adminPool.end());
    await adminPool.query(await readPhase1SqlFile('000_extensions.sql'));
    await adminPool.query(await readPhase1SqlFile('001_roles.sql'));
    await adminPool.query(`ALTER ROLE migration_owner WITH LOGIN PASSWORD '${migrationPassword}';`);
    await adminPool.query(`ALTER ROLE app_runtime WITH LOGIN PASSWORD '${appPassword}';`);
    await adminPool.query(
      `ALTER ROLE checkpoint_runtime WITH LOGIN PASSWORD '${checkpointPassword}';`,
    );

    migrationPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'migration_owner', migrationPassword),
      max: 2,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'cp-a', 'CP A'), ($2, 'cp-b', 'CP B');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug) VALUES ($1, $3, 'App A', 'app-a'), ($2, $4, 'App B', 'app-b');`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.api_keys (id, tenant_id, application_id, key_prefix, key_hash, label, scopes) VALUES
        ($1, $3, $5, 'vajra_cp_a', '$argon2id$p', 'KA', ARRAY['chat:complete']),
        ($2, $4, $6, 'vajra_cp_b', '$argon2id$p', 'KB', ARRAY['chat:complete']);`,
      [KEY_A, KEY_B, TENANT_A, TENANT_B, APP_A, APP_B],
    );
    await adminPool.query(
      `INSERT INTO public.processing_requests (id, tenant_id, application_id, api_key_id, correlation_id, status, model) VALUES
        ($1, $3, $5, $7, 'corr-a', 'pending_approval', 'synthetic-model-v1'),
        ($2, $4, $6, $8, 'corr-b', 'pending_approval', 'synthetic-model-v1');`,
      [REQ_A, REQ_B, TENANT_A, TENANT_B, APP_A, APP_B, KEY_A, KEY_B],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 2,
    });
    cleanupTasks.push(() => appPool.end());

    checkpointPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'checkpoint_runtime', checkpointPassword),
      max: 2,
    });
    cleanupTasks.push(() => checkpointPool.end());

    await setupCortexCheckpointTables(adminPool, 'langgraph_checkpoint');
    saver = new PostgresSaver(checkpointPool, undefined, { schema: 'langgraph_checkpoint' });
  });

  afterAll(async () => {
    while (cleanupTasks.length > 0) {
      const fn = cleanupTasks.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('isolates LangGraph checkpoints to checkpoint_runtime, blocks cross-tenant thread resume, and prunes expired threads', async () => {
    // 1. Role separation: app_runtime cannot touch langgraph_checkpoint; checkpoint_runtime cannot touch public tables or run DDL/TRUNCATE.
    await expect(
      appPool.query('SELECT count(*) FROM langgraph_checkpoint.checkpoints;'),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      checkpointPool.query('SELECT count(*) FROM public.processing_requests;'),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      checkpointPool.query('CREATE TABLE langgraph_checkpoint.rogue_tbl (id int);'),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      checkpointPool.query('TRUNCATE TABLE langgraph_checkpoint.checkpoints;'),
    ).rejects.toMatchObject({ code: '42501' });

    const threadRepo = createPostgresCortexThreadRepository(appPool);
    const stateA = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: REQ_A,
      request: {
        model: 'synthetic-model-v1',
        messages: [{ role: 'user', content: 'RAW_CANARY_MUST_NOT_BE_IN_CHECKPOINT' }],
        metadata: { purpose: 'kyc_support' },
      },
      dataPrincipalRef: `dp_v1_${'c'.repeat(64)}`,
      inspections: [
        {
          engineVersion: '0.3.0',
          originalLength: 36,
          obfuscationDetected: true,
          findings: [
            {
              entityType: 'IN_PAN',
              start: 0,
              end: 10,
              confidence: 0.99,
              confidenceTier: 'confirmed',
              detectorId: 'in_pan_v1',
              detectorVersion: '0.3.0',
              validationStatus: 'valid',
              sensitivity: 'high',
              viewId: 'zero_width_stripped',
            },
          ],
        },
      ],
      decision: {
        decisionId: crypto.randomUUID(),
        decision: 'REQUIRE_HUMAN_APPROVAL',
        baseDecision: 'REQUIRE_HUMAN_APPROVAL',
        route: 'agentic_analysis',
        policyVersion: 'phase2-deterministic-v0.2.0',
        ruleIds: ['VAJRA-P2-OBFUSCATION-001'],
        reasonCode: 'obfuscated_pii_requires_review',
        evaluatedAt: '2026-12-21T00:00:00.000Z',
      },
      consentSummary: { hasActiveConsent: true, purpose: 'kyc_support', source: 'structured_db' },
    });

    const graph = createCortexGraph({
      adapter: createDeterministicCortexAdapter(),
      toolGatewayFactory: (s) =>
        createCortexToolGateway({
          tenantId: s.tenantId,
          jurisdiction: s.jurisdiction,
          dataPrincipalRef: s.dataPrincipalRef,
          registeredPurpose: s.registeredPurpose,
          policyVersion: s.policyVersion,
          activeRuleIds: s.baseRuleIds,
          maxToolCalls: 6,
          handlers: {
            searchLexicon: () => Promise.resolve([]),
            lookupConsent: () => Promise.resolve(s.consentSummary),
          },
        }),
      checkpointer: saver,
    });

    // 2. Tenant A persists interrupted checkpoint; raw prompt never enters checkpoint blobs.
    const paused = await invokeAuthorizedCortexGraph({
      graph,
      threadRepository: threadRepo,
      state: stateA,
      ttlMs: 60_000,
    });
    expect(paused.interrupted).toBe(true);
    expect(paused.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');

    const rawBlobCheck = await adminPool.query<{ hits: string }>(
      `SELECT count(*)::text AS hits FROM langgraph_checkpoint.checkpoint_blobs
       WHERE thread_id = $1 AND position(convert_to('RAW_CANARY', 'UTF8') in coalesce(blob, ''::bytea)) > 0;`,
      [stateA.threadId],
    );
    expect(rawBlobCheck.rows[0]?.hits).toBe('0');

    // 3. Tenant B cannot resume Tenant A's threadId (fails closed before touching PostgresSaver).
    await expect(
      resumeAuthorizedCortexGraph({
        graph,
        threadRepository: threadRepo,
        tenantId: TENANT_B,
        threadId: stateA.threadId,
        resume: { outcome: 'approved_for_resubmission' },
      }),
    ).rejects.toBeInstanceOf(CortexThreadAccessError);

    // 4. Tenant A resumes cleanly.
    const resumed = await resumeAuthorizedCortexGraph({
      graph,
      threadRepository: threadRepo,
      tenantId: TENANT_A,
      threadId: stateA.threadId,
      resume: { outcome: 'approved_for_resubmission' },
    });
    expect(resumed.interrupted).toBe(false);
    expect(resumed.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(resumed.humanReviewOutcome).toBe('approved_for_resubmission');

    // 5. Retention cleanup prunes expired checkpoint rows from langgraph_checkpoint.
    await adminPool.query(
      "UPDATE public.cortex_threads SET expires_at = now() - interval '1 minute' WHERE id = $1;",
      [stateA.threadId],
    );
    const pruned = await pruneExpiredCortexThreads({
      tenantId: TENANT_A,
      threadRepository: threadRepo,
      checkpointer: saver,
    });
    expect(pruned).toEqual({ prunedCount: 1, prunedThreadIds: [stateA.threadId] });

    const remaining = await adminPool.query<{ count: string }>(
      'SELECT count(*)::text AS count FROM langgraph_checkpoint.checkpoints WHERE thread_id = $1;',
      [stateA.threadId],
    );
    expect(remaining.rows[0]?.count).toBe('0');
  });
});
