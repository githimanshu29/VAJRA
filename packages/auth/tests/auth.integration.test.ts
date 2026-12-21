import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  authenticateApiKey,
  createPostgresApiKeyLookupRepository,
  generateApiKey,
  hashApiKeySecret,
} from '@vajra/auth';
import { bootstrapDatabase, readPhase1SqlFile } from '@vajra/database';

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

describe('@vajra/auth PostgreSQL integration (Testcontainers + app_runtime)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;

  const activeKeyA = generateApiKey();
  const rotatingKeyA = generateApiKey();
  const expiredRotationKeyA = generateApiKey();
  const revokedKeyB = generateApiKey();
  const expiredKeyB = generateApiKey();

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
        ($1, $3, 'App A', 'app-a', ARRAY['support_chat']),
        ($2, $4, 'App B', 'app-b', '{}'::text[]);`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );

    const [hashActiveA, hashRotatingA, hashExpiredRotA, hashRevokedB, hashExpiredB] =
      await Promise.all([
        hashApiKeySecret(activeKeyA.keySecret),
        hashApiKeySecret(rotatingKeyA.keySecret),
        hashApiKeySecret(expiredRotationKeyA.keySecret),
        hashApiKeySecret(revokedKeyB.keySecret),
        hashApiKeySecret(expiredKeyB.keySecret),
      ]);

    const activeIdA = 'aaaa1111-1111-4111-8111-111111111111';
    await adminPool.query(
      `INSERT INTO public.api_keys (id, tenant_id, application_id, key_prefix, key_hash, label, scopes, status, expires_at, rotation_expires_at, rotated_from_key_id)
       VALUES
         ($1, $2, $3, $4, $5, 'Active A', ARRAY['chat:complete'], 'active', NULL, NULL, NULL),
         ('aaaa2222-2222-4222-8222-222222222222', $2, $3, $6, $7, 'Rotating A', ARRAY['chat:complete'], 'rotating', NULL, now() + interval '1 hour', $1),
         ('aaaa3333-3333-4333-8333-333333333333', $2, $3, $14, $15, 'Expired Rotation A', ARRAY['chat:complete'], 'rotating', NULL, now() - interval '1 minute', $1),
         ('bbbb1111-1111-4111-8111-111111111111', $8, $9, $10, $11, 'Revoked B', ARRAY['chat:complete'], 'revoked', NULL, NULL, NULL),
         ('bbbb2222-2222-4222-8222-222222222222', $8, $9, $12, $13, 'Expired B', ARRAY['chat:complete'], 'active', now() - interval '1 hour', NULL, NULL);`,
      [
        activeIdA,
        TENANT_A,
        APP_A,
        activeKeyA.keyPrefix,
        hashActiveA,
        rotatingKeyA.keyPrefix,
        hashRotatingA,
        TENANT_B,
        APP_B,
        revokedKeyB.keyPrefix,
        hashRevokedB,
        expiredKeyB.keyPrefix,
        hashExpiredB,
        expiredRotationKeyA.keyPrefix,
        hashExpiredRotA,
      ],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 1,
    });
    cleanupTasks.push(() => appPool.end());
  });

  afterAll(async () => {
    while (cleanupTasks.length > 0) {
      const cleanup = cleanupTasks.pop();
      if (cleanup !== undefined) {
        await cleanup();
      }
    }
  });

  it('authenticates active and rotating keys through app_runtime without BYPASSRLS', async () => {
    const repository = createPostgresApiKeyLookupRepository(appPool);

    const active = await authenticateApiKey({
      rawKey: activeKeyA.plaintextKey,
      repository,
      requiredScopes: ['chat:complete'],
    });
    expect(active.ok).toBe(true);
    if (active.ok) {
      expect(active.context.tenantId).toBe(TENANT_A);
      expect(active.context.applicationId).toBe(APP_A);
      expect(active.context.allowedPurposes).toEqual(['support_chat']);
      expect(active.context.keyStatus).toBe('active');
    }

    const rotating = await authenticateApiKey({
      rawKey: rotatingKeyA.plaintextKey,
      repository,
      requiredScopes: ['chat:complete'],
    });
    expect(rotating.ok).toBe(true);
    if (rotating.ok) {
      expect(rotating.context.tenantId).toBe(TENANT_A);
      expect(rotating.context.keyStatus).toBe('rotating');
    }
  });

  it('rejects revoked, expired, and wrong-secret keys against PostgreSQL', async () => {
    const repository = createPostgresApiKeyLookupRepository(appPool);

    expect(await authenticateApiKey({ rawKey: revokedKeyB.plaintextKey, repository })).toEqual({
      ok: false,
      reason: 'key_revoked',
    });

    expect(await authenticateApiKey({ rawKey: expiredKeyB.plaintextKey, repository })).toEqual({
      ok: false,
      reason: 'key_expired',
    });

    expect(
      await authenticateApiKey({ rawKey: expiredRotationKeyA.plaintextKey, repository }),
    ).toEqual({
      ok: false,
      reason: 'key_expired',
    });

    await expect(
      adminPool.query(
        `INSERT INTO public.api_keys (tenant_id, application_id, key_prefix, key_hash, label, status, rotation_expires_at)
         VALUES ($1, $2, 'vajra_bad_rot_no_exp', '$argon2id$placeholder', 'Invalid Rotating', 'rotating', NULL);`,
        [TENANT_A, APP_A],
      ),
    ).rejects.toMatchObject({ code: '23514' });

    const tamperedSecret = `vajra_${activeKeyA.keyPrefix}_${generateApiKey().keySecret}`;
    expect(await authenticateApiKey({ rawKey: tamperedSecret, repository })).toEqual({
      ok: false,
      reason: 'invalid_secret',
    });
  });
});
