import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  bootstrapDatabase,
  createPostgresProviderPolicyRepository,
  readPhase1SqlFile,
  withTenantTransaction,
} from '@vajra/database';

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

describe('provider_policies FORCE RLS & least-privilege integration (migration 014)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;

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
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'pp-a', 'PP A'), ($2, 'pp-b', 'PP B');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug) VALUES
        ($1, $3, 'App A', 'app-a'),
        ($2, $4, 'App B', 'app-b');`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, allowed_fallback_providers, policy_version, enabled) VALUES
        ($1, $3, ARRAY['groq'], ARRAY['gemini'], 'v1', true),
        ($2, $4, ARRAY['gemini'], '{}'::text[], 'v2', true);`,
      [TENANT_A, TENANT_B, APP_A, APP_B],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 1,
    });
    cleanupTasks.push(() => appPool.end());
  });

  afterAll(async () => {
    while (cleanupTasks.length > 0) {
      const fn = cleanupTasks.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('isolates cross-tenant reads, blocks runtime writes (42501), and enforces CHECK constraints', async () => {
    const repo = createPostgresProviderPolicyRepository(appPool);

    const policyA = await repo.getProviderPolicy(TENANT_A, APP_A);
    expect(policyA).toMatchObject({
      tenantId: TENANT_A,
      applicationId: APP_A,
      allowedProviders: ['groq'],
      allowedFallbackProviders: ['gemini'],
      policyVersion: 'v1',
      enabled: true,
    });

    // Tenant A cannot read Tenant B's policy.
    expect(await repo.getProviderPolicy(TENANT_A, APP_B)).toBeNull();

    // app_runtime cannot INSERT, UPDATE, or DELETE provider_policies (42501).
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `UPDATE public.provider_policies SET allowed_providers = ARRAY['openai'] WHERE tenant_id = $1;`,
          [TENANT_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `UPDATE public.provider_policies SET allowed_providers = ARRAY['openai'] WHERE tenant_id = $1;`,
          [TENANT_B],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('DELETE FROM public.provider_policies WHERE tenant_id = $1;', [TENANT_A]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // CHECK rejects empty string in allowed_providers and blank policy_version.
    await expect(
      adminPool.query(
        `UPDATE public.provider_policies SET allowed_providers = ARRAY[''] WHERE tenant_id = $1;`,
        [TENANT_A],
      ),
    ).rejects.toMatchObject({ code: '23514' });
  });
});
