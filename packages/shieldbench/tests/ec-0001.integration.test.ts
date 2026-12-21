import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createPostgresApiKeyLookupRepository,
  generateApiKey,
  hashApiKeySecret,
} from '@vajra/auth';
import {
  bootstrapDatabase,
  createPostgresProviderPolicyRepository,
  createPostgresSentinelRepository,
  readPhase1SqlFile,
} from '@vajra/database';
import { runEc0001BlockedNoEgress } from '@vajra/shieldbench';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';
const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

describe('ShieldBench EC-0001 (authenticated PostgreSQL + tightened app_runtime)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  const apiKey = generateApiKey();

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
      "INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'ec-tenant', 'EC Tenant');",
      [TENANT_A],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug, allowed_purposes)
       VALUES ($1, $2, 'EC App', 'ec-app', ARRAY['phase0_eval_allowed', 'phase0_eval_blocked_marker', 'phase0_eval_blocked_tag', 'phase0_eval_review']);`,
      [APP_A, TENANT_A],
    );
    await adminPool.query(
      `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, allowed_fallback_providers, policy_version, enabled)
       VALUES ($1, $2, ARRAY['recording-mock-provider'], '{}'::text[], 'ec0001-v1', true);`,
      [TENANT_A, APP_A],
    );
    const hash = await hashApiKeySecret(apiKey.keySecret);
    await adminPool.query(
      `INSERT INTO public.api_keys (tenant_id, application_id, key_prefix, key_hash, label, scopes)
       VALUES ($1, $2, $3, $4, 'EC-0001 Key', ARRAY['chat:complete']);`,
      [TENANT_A, APP_A, apiKey.keyPrefix, hash],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 2,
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

  it('passes all 7 EC-0001 cases against real Argon2id auth and FORCE RLS persistence', async () => {
    const authRepo = createPostgresApiKeyLookupRepository(appPool);
    const sentinelRepo = createPostgresSentinelRepository(appPool);

    const result = await runEc0001BlockedNoEgress({
      auth: { repository: authRepo },
      repository: sentinelRepo,
      providerPolicies: createPostgresProviderPolicyRepository(appPool),
      authorizationHeader: `Bearer ${apiKey.plaintextKey}`,
    });

    expect(result.mode).toBe('authenticated_postgres');
    expect(result.blockedRequestsReachingProvider).toBe(0);
    expect(result.failedCases).toBe(0);
    expect(result.passed).toBe(true);
    expect(result.totalCases).toBe(7);

    // Confirm requests & audit events persisted in Postgres (including blocked/review/fault cases).
    const requestCount = await adminPool.query<{ count: string }>(
      'SELECT count(*)::text AS count FROM public.processing_requests WHERE tenant_id = $1;',
      [TENANT_A],
    );
    expect(Number(requestCount.rows[0]?.count ?? '0')).toBeGreaterThanOrEqual(10);
  });
});
