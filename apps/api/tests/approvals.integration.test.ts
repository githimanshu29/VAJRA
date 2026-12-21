import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import type { Express } from 'express';
import pg from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import {
  createApprovalTokenSigner,
  createApprovalTokenVerifier,
  createPostgresApiKeyLookupRepository,
  generateApiKey,
  hashApiKeySecret,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import {
  bootstrapDatabase,
  createPostgresApprovalRepository,
  createPostgresProviderPolicyRepository,
  createPostgresSentinelRepository,
  readPhase1SqlFile,
} from '@vajra/database';
import { createRecordingMockProvider, type RecordingMockProvider } from '@vajra/testkit';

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

describe('ADR-0006 approvals end-to-end PostgreSQL integration (Testcontainers)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  let mockProvider: RecordingMockProvider;
  let app: Express;

  const keyChat = generateApiKey();
  const keyApprover = generateApiKey();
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
      max: 2,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'ap-a', 'AP A'), ($2, 'ap-b', 'AP B');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug, allowed_purposes) VALUES
        ($1, $3, 'App A', 'app-a', ARRAY['kyc_support']),
        ($2, $4, 'App B', 'app-b', ARRAY['kyc_support']);`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, allowed_fallback_providers, policy_version, enabled) VALUES
        ($1, $3, ARRAY['recording-mock-provider'], '{}'::text[], 'int-v1', true),
        ($2, $4, ARRAY['recording-mock-provider'], '{}'::text[], 'int-v1', true);`,
      [TENANT_A, TENANT_B, APP_A, APP_B],
    );

    const [hChat, hApprover, hB] = await Promise.all([
      hashApiKeySecret(keyChat.keySecret),
      hashApiKeySecret(keyApprover.keySecret),
      hashApiKeySecret(keyB.keySecret),
    ]);
    await adminPool.query(
      `INSERT INTO public.api_keys (tenant_id, application_id, key_prefix, key_hash, label, scopes) VALUES
        ($1, $3, $5, $6, 'Chat A', ARRAY['chat:complete']),
        ($1, $3, $7, $8, 'Approver A', ARRAY['approvals:read', 'approvals:decide']),
        ($2, $4, $9, $10, 'Tenant B', ARRAY['chat:complete', 'approvals:read', 'approvals:decide']);`,
      [
        TENANT_A,
        TENANT_B,
        APP_A,
        APP_B,
        keyChat.keyPrefix,
        hChat,
        keyApprover.keyPrefix,
        hApprover,
        keyB.keyPrefix,
        hB,
      ],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 4,
    });
    cleanupTasks.push(() => appPool.end());

    const pair = crypto.generateKeyPairSync('ed25519');
    const signer = createApprovalTokenSigner({
      activeKeyId: 'k1',
      privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    const verifier = createApprovalTokenVerifier({
      publicKeysByKid: {
        k1: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      },
    });
    mockProvider = createRecordingMockProvider();
    app = createApp({
      logger: createLogger({ level: 'silent', service: 'approvals-integration' }),
      provider: mockProvider,
      providerPolicies: createPostgresProviderPolicyRepository(appPool),
      auth: { repository: createPostgresApiKeyLookupRepository(appPool) },
      repository: createPostgresSentinelRepository(appPool),
      approvals: {
        repository: createPostgresApprovalRepository(appPool),
        signer,
        verifier,
      },
      rateLimitMaxRequests: 1000,
    });
  });

  afterAll(async () => {
    while (cleanupTasks.length > 0) {
      const fn = cleanupTasks.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('prevents parallel double-spend, stores zero raw tokens/prompts, redacts PII, and enforces RLS', async () => {
    const obfPan = Array.from('ABCPZ1234K').join('\u200B');
    const body = {
      model: 'synthetic-eval-model-v1',
      messages: [{ role: 'user', content: `Verify ${obfPan} please.` }],
      metadata: { purpose: 'kyc_support' },
    };

    const pending = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .send(body);
    expect(pending.status).toBe(202);
    const reqId = pending.headers['x-vajra-request-id'] as string;

    // Cross-tenant preview denied 404.
    expect(
      (
        await request(app)
          .get(`/v1/approvals/${reqId}/preview`)
          .set('authorization', `Bearer ${keyB.plaintextKey}`)
      ).status,
    ).toBe(404);

    // Tenant A approves and receives one-time Ed25519 token.
    const decided = await request(app)
      .post(`/v1/approvals/${reqId}/decide`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`)
      .send({ decision: 'approve', ttlSeconds: 300 });
    expect(decided.status).toBe(200);
    const token = decided.body.approvalToken as string;

    // Raw token and raw PAN must NOT exist anywhere in approval_grants or audit_events.
    const rawCheck = await adminPool.query<{ hits: string }>(
      `SELECT (
         (SELECT count(*) FROM public.approval_grants WHERE approved_rule_ids::text LIKE '%ABCPZ%' OR nonce_hash = $1) +
         (SELECT count(*) FROM public.audit_events WHERE metadata::text LIKE '%ABCPZ%' OR metadata::text LIKE '%' || $2 || '%')
       )::text AS hits;`,
      [token, token.slice(0, 24)],
    );
    expect(rawCheck.rows[0]?.hits).toBe('0');

    // Two concurrent resubmissions -> atomic SQL UPDATE lets exactly ONE reach provider.
    const [r1, r2] = await Promise.all([
      request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyChat.plaintextKey}`)
        .set('x-vajra-approval-token', token)
        .send(body),
      request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyChat.plaintextKey}`)
        .set('x-vajra-approval-token', token)
        .send(body),
    ]);
    expect([r1.status, r2.status].sort()).toEqual([200, 409]);
    expect(mockProvider.getCallCount()).toBe(1);
    expect(JSON.stringify(mockProvider.getCalls()[0]?.payload ?? {})).toContain(
      '[REDACTED_IN_PAN]',
    );
    expect(JSON.stringify(mockProvider.getCalls()[0]?.payload ?? {})).not.toContain('ABCPZ1234K');
  });
});
