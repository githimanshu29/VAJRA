import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  bootstrapDatabase,
  createPostgresQuotas,
  DATABASE_MIGRATIONS,
  MigrationChecksumMismatchError,
  readPhase1SqlFile,
  withClearedTenantTransaction,
  withTenantTransaction,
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
const CONSENT_A = 'aaaa5555-5555-4555-8555-555555555555';
const CONSENT_B = 'bbbb6666-6666-4666-8666-666666666666';
const PREFIX_A = 'vajra_test_prefix_a';
const PREFIX_B = 'vajra_test_prefix_b';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

function getPgErrorCode(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null && 'code' in err && typeof err.code === 'string') {
    return err.code;
  }
  return undefined;
}

describe('PostgreSQL Phase 1 RLS isolation matrix (Testcontainers + pgvector)', () => {
  const cleanupTasks: Array<() => Promise<unknown>> = [];
  let container: StartedPostgreSqlContainer;
  let adminPool: pg.Pool;
  let migrationPool: pg.Pool;
  let appPool: pg.Pool;
  let appPasswordForQuotas: string;

  beforeAll(async () => {
    container = await new PostgreSqlContainer(PGVECTOR_IMAGE).start();
    cleanupTasks.push(() => container.stop());
    const baseUri = container.getConnectionUri();
    const migrationPassword = crypto.randomBytes(16).toString('hex');
    const appPassword = crypto.randomBytes(16).toString('hex');

    appPasswordForQuotas = appPassword;
    adminPool = new Pool({ connectionString: baseUri, max: 2 });
    cleanupTasks.push(() => adminPool.end());

    // 1. Bootstrap extension and roles as container superuser.
    await adminPool.query(await readPhase1SqlFile('000_extensions.sql'));
    await adminPool.query(await readPhase1SqlFile('001_roles.sql'));
    await adminPool.query(`ALTER ROLE migration_owner WITH LOGIN PASSWORD '${migrationPassword}';`);
    await adminPool.query(`ALTER ROLE app_runtime WITH LOGIN PASSWORD '${appPassword}';`);

    // 2. Apply schema, hardening, FORCE RLS, and auth_lookup v2 via repeatable bootstrap runner.
    migrationPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'migration_owner', migrationPassword),
      max: 2,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    // 4. Seed synthetic fixtures for Tenant A and Tenant B as admin (FORCE RLS blocks owner too).
    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'tenant-a', 'Tenant A'), ($2, 'tenant-b', 'Tenant B');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.tenant_members (tenant_id, email, role, status) VALUES
        ($1, 'owner-a@synthetic.test', 'owner', 'active'),
        ($2, 'owner-b@synthetic.test', 'owner', 'active');`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.applications (id, tenant_id, name, slug, allowed_purposes) VALUES
        ($1, $3, 'App A', 'app-a', ARRAY['support_chat']),
        ($2, $4, 'App B', 'app-b', '{}'::text[]);`,
      [APP_A, APP_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.api_keys (id, tenant_id, application_id, key_prefix, key_hash, label, scopes) VALUES
        ($1, $3, $5, $7, '$argon2id$synthetic_placeholder_a', 'Key A', ARRAY['chat:complete']),
        ($2, $4, $6, $8, '$argon2id$synthetic_placeholder_b', 'Key B', ARRAY['chat:complete']);`,
      [KEY_A, KEY_B, TENANT_A, TENANT_B, APP_A, APP_B, PREFIX_A, PREFIX_B],
    );
    await adminPool.query(
      `INSERT INTO public.consent_records (id, tenant_id, subject_ref, purpose, status, source) VALUES
        ($1, $3, 'subj_a_001', 'support_chat', 'granted', 'synthetic_seed'),
        ($2, $4, 'subj_b_001', 'support_chat', 'granted', 'synthetic_seed');`,
      [CONSENT_A, CONSENT_B, TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.processing_requests (id, tenant_id, application_id, api_key_id, correlation_id, status, model) VALUES
        ($1, $3, $5, $7, 'corr-a', 'completed', 'synthetic-model-v1'),
        ($2, $4, $6, $8, 'corr-b', 'completed', 'synthetic-model-v1');`,
      [REQ_A, REQ_B, TENANT_A, TENANT_B, APP_A, APP_B, KEY_A, KEY_B],
    );
    await adminPool.query(
      `INSERT INTO public.security_decisions (tenant_id, request_id, base_decision, final_decision, route, policy_version, reason_code) VALUES
        ($1, $3, 'ALLOW_UNMODIFIED', 'ALLOW_REDACTED', 'deterministic_fast_path', 'phase1-test', 'test_a'),
        ($2, $4, 'BLOCK', 'BLOCK', 'deterministic_fast_path', 'phase1-test', 'test_b');`,
      [TENANT_A, TENANT_B, REQ_A, REQ_B],
    );
    await adminPool.query(
      `INSERT INTO public.audit_events (tenant_id, request_id, correlation_id, event_type, outcome, actor_type, actor_id) VALUES
        ($1, $3, 'corr-a', 'request.completed', 'ok', 'api_key', $5),
        ($2, $4, 'corr-b', 'request.blocked', 'blocked', 'api_key', $6);`,
      [TENANT_A, TENANT_B, REQ_A, REQ_B, KEY_A, KEY_B],
    );

    // 5. Runtime pool strictly limited to max=1 so pooled-connection reuse is exercised on every call.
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

  it('installs pgvector extension and keeps app_runtime unprivileged and non-owner', async () => {
    const ext = await adminPool.query<{ extname: string }>(
      "SELECT extname FROM pg_extension WHERE extname = 'vector';",
    );
    expect(ext.rows[0]?.extname).toBe('vector');

    const roleInfo = await adminPool.query<{
      rolsuper: boolean;
      rolbypassrls: boolean;
      rolcreatedb: boolean;
      rolcreaterole: boolean;
    }>(
      "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = 'app_runtime';",
    );
    expect(roleInfo.rows[0]).toEqual({
      rolsuper: false,
      rolbypassrls: false,
      rolcreatedb: false,
      rolcreaterole: false,
    });

    const ownedTables = await adminPool.query<{ count: string }>(
      "SELECT count(*)::text AS count FROM pg_tables WHERE schemaname = 'public' AND tableowner = 'app_runtime';",
    );
    expect(ownedTables.rows[0]?.count).toBe('0');

    // app_runtime must not be able to assume auth_lookup or migration_owner.
    await expect(appPool.query('SET ROLE auth_lookup;')).rejects.toMatchObject({ code: '42501' });
    await expect(appPool.query('SET ROLE migration_owner;')).rejects.toMatchObject({
      code: '42501',
    });
  });

  it('isolates SELECT across all 8 tenant-owned tables under app_runtime', async () => {
    const tablesWithTenantId = [
      'tenant_members',
      'applications',
      'api_keys',
      'consent_records',
      'processing_requests',
      'security_decisions',
      'audit_events',
    ] as const;

    await withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
      const tenantRows = await client.query<{ id: string }>('SELECT id FROM public.tenants;');
      expect(tenantRows.rows.map((r) => r.id)).toEqual([TENANT_A]);

      for (const table of tablesWithTenantId) {
        const res = await client.query<{ tenant_id: string }>(
          `SELECT tenant_id FROM public.${table};`,
        );
        expect(res.rows.length).toBeGreaterThan(0);
        expect(res.rows.every((r) => r.tenant_id === TENANT_A)).toBe(true);
      }
    });

    await withTenantTransaction(appPool, TENANT_B, async ({ client }) => {
      const tenantRows = await client.query<{ id: string }>('SELECT id FROM public.tenants;');
      expect(tenantRows.rows.map((r) => r.id)).toEqual([TENANT_B]);

      for (const table of tablesWithTenantId) {
        const res = await client.query<{ tenant_id: string }>(
          `SELECT tenant_id FROM public.${table};`,
        );
        expect(res.rows.length).toBeGreaterThan(0);
        expect(res.rows.every((r) => r.tenant_id === TENANT_B)).toBe(true);
      }
    });
  });

  it('blocks cross-tenant INSERT/UPDATE and enforces tightened migration-006 app_runtime privileges', async () => {
    // Migration 006: app_runtime is strictly SELECT-only on applications, api_keys, and consent_records.
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `INSERT INTO public.applications (tenant_id, name, slug) VALUES ($1, 'Rogued', 'rogued');`,
          [TENANT_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `INSERT INTO public.api_keys (tenant_id, application_id, key_prefix, key_hash, label)
           VALUES ($1, $2, 'vajra_rogued_prefix', '$argon2id$fake', 'Rogued');`,
          [TENANT_A, APP_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.api_keys SET status = 'active' WHERE id = $1;", [KEY_A]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('DELETE FROM public.consent_records WHERE id = $1;', [CONSENT_A]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.consent_records SET purpose = 'hijacked' WHERE id = $1;", [
          CONSENT_A,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Column-level UPDATE restriction on processing_requests: immutable columns denied (42501).
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('UPDATE public.processing_requests SET tenant_id = $1 WHERE id = $2;', [
          TENANT_B,
          REQ_A,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          "UPDATE public.processing_requests SET request_hash = 'tampered' WHERE id = $1;",
          [REQ_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.processing_requests SET model = 'evil-model' WHERE id = $1;", [
          REQ_A,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Allowed lifecycle column UPDATE is still strictly isolated by RLS (0 rows for Tenant B).
    await withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
      const updatedB = await client.query(
        "UPDATE public.processing_requests SET status = 'failed' WHERE id = $1;",
        [REQ_B],
      );
      expect(updatedB.rowCount).toBe(0);

      const updatedA = await client.query(
        "UPDATE public.processing_requests SET status = 'completed' WHERE id = $1;",
        [REQ_A],
      );
      expect(updatedA.rowCount).toBe(1);
    });

    // Cross-tenant INSERT on processing_requests rejected by WITH CHECK (42501).
    let insertErr: unknown;
    try {
      await withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
        await client.query(
          `INSERT INTO public.processing_requests (tenant_id, application_id, api_key_id, correlation_id, status, model)
           VALUES ($1, $2, $3, 'spoof', 'received', 'synthetic-model-v1');`,
          [TENANT_B, APP_B, KEY_B],
        );
      });
    } catch (err) {
      insertErr = err;
    }
    expect(getPgErrorCode(insertErr)).toBe('42501');

    // Append-only enforcement on audit_events and security_decisions.
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.audit_events SET outcome = 'tampered';"),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('DELETE FROM public.audit_events;'),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.security_decisions SET final_decision = 'ALLOW_UNMODIFIED';"),
      ),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('fails closed when app.tenant_id is missing, empty, or malformed UUID', async () => {
    await withClearedTenantTransaction(appPool, async ({ client }) => {
      const rows = await client.query('SELECT id FROM public.consent_records;');
      expect(rows.rows).toEqual([]);
    });

    await expect(
      withClearedTenantTransaction(appPool, ({ client }) =>
        client.query(
          `INSERT INTO public.processing_requests (tenant_id, application_id, api_key_id, correlation_id, status, model)
           VALUES ($1, $2, $3, 'no_ctx', 'received', 'synthetic-model-v1');`,
          [TENANT_A, APP_A, KEY_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    const client = await appPool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id', 'invalid-uuid', true);");
      await expect(client.query('SELECT id FROM public.consent_records;')).rejects.toMatchObject({
        code: '22P02',
      });
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });

  it('never leaks tenant context across pooled connection reuse after commit or rollback', async () => {
    // max: 1 ensures every transaction reuses the exact same physical backend connection.
    await withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
      const res = await client.query<{ tenant_id: string }>(
        'SELECT tenant_id FROM public.consent_records;',
      );
      expect(res.rows.map((r) => r.tenant_id)).toEqual([TENANT_A]);
    });

    await withClearedTenantTransaction(appPool, async ({ client }) => {
      const res = await client.query('SELECT id FROM public.consent_records;');
      expect(res.rows).toEqual([]);
    });

    await expect(
      withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
        await client.query('SELECT id FROM public.consent_records;');
        throw new Error('simulated_failure');
      }),
    ).rejects.toThrow('simulated_failure');

    await withTenantTransaction(appPool, TENANT_B, async ({ client }) => {
      const res = await client.query<{ tenant_id: string }>(
        'SELECT tenant_id FROM public.consent_records;',
      );
      expect(res.rows.map((r) => r.tenant_id)).toEqual([TENANT_B]);
    });
  });

  it('verifies table-owner RLS bypass behavior with and without FORCE ROW LEVEL SECURITY', async () => {
    await migrationPool.query(
      'CREATE TABLE public.rls_owner_check (id integer PRIMARY KEY, tenant_id uuid NOT NULL);',
    );
    try {
      await migrationPool.query(
        'INSERT INTO public.rls_owner_check (id, tenant_id) VALUES (1, $1), (2, $2);',
        [TENANT_A, TENANT_B],
      );
      await migrationPool.query('ALTER TABLE public.rls_owner_check ENABLE ROW LEVEL SECURITY;');
      await migrationPool.query(
        'CREATE POLICY rls_owner_check_pol ON public.rls_owner_check USING (tenant_id = public.vajra_current_tenant_id());',
      );

      // Without FORCE RLS, table owner bypasses RLS and sees both rows.
      const withoutForce = await migrationPool.query('SELECT id FROM public.rls_owner_check;');
      expect(withoutForce.rows).toHaveLength(2);

      // With FORCE RLS, table owner is subject to RLS and sees 0 rows without context.
      await migrationPool.query('ALTER TABLE public.rls_owner_check FORCE ROW LEVEL SECURITY;');
      const withForce = await migrationPool.query('SELECT id FROM public.rls_owner_check;');
      expect(withForce.rows).toHaveLength(0);
    } finally {
      await migrationPool.query('DROP TABLE IF EXISTS public.rls_owner_check;');
    }
  });

  it('enforces monotonic decision CHECK and composite cross-tenant foreign keys in Postgres', async () => {
    await expect(
      adminPool.query(
        `INSERT INTO public.security_decisions (tenant_id, request_id, base_decision, final_decision, route, policy_version, reason_code)
         VALUES ($1, $2, 'BLOCK', 'ALLOW_UNMODIFIED', 'deterministic_fast_path', 'test', 'illegal_relaxation');`,
        [TENANT_A, REQ_A],
      ),
    ).rejects.toMatchObject({ code: '23514' });

    // Pairing Tenant A with Tenant B's application_id violates composite FK (23503).
    await expect(
      adminPool.query(
        `INSERT INTO public.processing_requests (tenant_id, application_id, api_key_id, correlation_id, status, model)
         VALUES ($1, $2, $3, 'corr-cross', 'received', 'synthetic-model-v1');`,
        [TENANT_A, APP_B, KEY_A],
      ),
    ).rejects.toMatchObject({ code: '23503' });
  });

  it('exposes only the exact matching prefix through vajra_auth_lookup_api_key', async () => {
    const foundA = await withClearedTenantTransaction(appPool, ({ client }) =>
      client.query<{
        api_key_id: string;
        tenant_id: string;
        application_id: string;
        allowed_purposes: string[];
      }>(
        'SELECT api_key_id, tenant_id, application_id, allowed_purposes FROM public.vajra_auth_lookup_api_key($1);',
        [PREFIX_A],
      ),
    );
    expect(foundA.rows).toEqual([
      {
        api_key_id: KEY_A,
        tenant_id: TENANT_A,
        application_id: APP_A,
        allowed_purposes: ['support_chat'],
      },
    ]);

    const foundB = await withClearedTenantTransaction(appPool, ({ client }) =>
      client.query<{
        api_key_id: string;
        tenant_id: string;
        application_id: string;
        allowed_purposes: string[];
      }>(
        'SELECT api_key_id, tenant_id, application_id, allowed_purposes FROM public.vajra_auth_lookup_api_key($1);',
        [PREFIX_B],
      ),
    );
    expect(foundB.rows).toEqual([
      {
        api_key_id: KEY_B,
        tenant_id: TENANT_B,
        application_id: APP_B,
        allowed_purposes: [],
      },
    ]);

    const missing = await withClearedTenantTransaction(appPool, ({ client }) =>
      client.query('SELECT api_key_id FROM public.vajra_auth_lookup_api_key($1);', [
        'vajra_nonexistent_prefix',
      ]),
    );
    expect(missing.rows).toEqual([]);
  });

  it('shares atomic limits across independent gateway pools and resumes after a cooldown', async () => {
    const other = new Pool({
      connectionString: buildRoleUri(
        container.getConnectionUri(),
        'app_runtime',
        appPasswordForQuotas,
      ),
      max: 4,
    });
    try {
      const config = { windowMs: 60000, tenantLimit: 11, keyLimit: 7, providerRpm: { groq: 8 } };
      const a = createPostgresQuotas(appPool, config),
        b = createPostgresQuotas(other, config);
      expect(await a.ready()).toBe(true);
      expect(await createPostgresQuotas(adminPool, config).ready()).toBe(false);
      const calls = await Promise.all(
        Array.from({ length: 40 }, (_, i) => (i % 2 ? a : b).takeRequest(TENANT_A, KEY_A)),
      );
      expect(calls.filter((x) => x === null)).toHaveLength(7);
      expect(calls.filter((x) => x?.scope === 'key')).toHaveLength(33);
      const second = await Promise.all(
        Array.from({ length: 7 }, () => a.takeRequest(TENANT_A, 'another-key')),
      );
      expect(second.filter((x) => x?.scope === 'tenant')).toHaveLength(3);
      expect(await b.takeRequest(TENANT_B, KEY_B)).toBeNull();
      const attempts = await Promise.all(
        Array.from({ length: 32 }, (_, i) => (i % 2 ? a : b).takeProvider('groq')),
      );
      expect(attempts.filter((n) => n === 0)).toHaveLength(8);
      await a.pauseProvider('gemini', 60000);
      await b.pauseProvider('gemini', 10);
      expect(await b.takeProvider('gemini')).toBeGreaterThan(1000);
      await adminPool.query(
        "UPDATE public.vajra_quota_windows SET expires_at=now(),paused_until=now() WHERE bucket LIKE 'provider:%'",
      );
      expect(await a.takeProvider('groq')).toBe(0);
      expect(await b.takeProvider('gemini')).toBe(0);
      await expect(appPool.query('SELECT * FROM public.vajra_quota_windows')).rejects.toMatchObject(
        { code: '42501' },
      );
      await expect(
        appPool.query('UPDATE public.vajra_quota_windows SET used=0'),
      ).rejects.toMatchObject({ code: '42501' });
    } finally {
      await other.end();
    }
  });

  it('keeps bootstrapDatabase repeatable, rejects altered checksums, and hides tracking table from app_runtime', async () => {
    const secondRun = await bootstrapDatabase({ adminPool, migrationPool });
    expect(secondRun.applied).toEqual([]);
    expect(secondRun.skipped).toHaveLength(DATABASE_MIGRATIONS.length);

    await expect(
      bootstrapDatabase({
        adminPool,
        migrationPool,
        sqlOverrides: { '004_phase1_hardening.sql': '-- tampered SQL' },
      }),
    ).rejects.toBeInstanceOf(MigrationChecksumMismatchError);

    await expect(
      appPool.query('SELECT name FROM public.vajra_schema_migrations;'),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('enforces FORCE RLS, SELECT-only grants, composite FKs, FTS tsvector, and pgvector(384) on Lexicon tables', async () => {
    const docA = '1111aaaa-1111-4111-8111-111111111111';
    const docB = '2222bbbb-2222-4222-8222-222222222222';
    const verA = '3333aaaa-3333-4333-8333-333333333333';
    const verB = '4444bbbb-4444-4444-8444-444444444444';
    const chunkA = '5555aaaa-5555-4555-8555-555555555555';
    const chunkB = '6666bbbb-6666-4666-8666-666666666666';
    const vecA = `[${[1, ...new Array<number>(383).fill(0)].join(',')}]`;
    const vecB = `[${[0, 1, ...new Array<number>(382).fill(0)].join(',')}]`;
    const fakeHash = 'a'.repeat(64);

    await adminPool.query(
      `INSERT INTO public.policy_documents (id, tenant_id, slug, title, jurisdiction, classification, source_uri, source_hash)
       VALUES
         ($1, $3, 'doc-a', 'Doc A', 'IN', 'internal', 'policy://a', $5),
         ($2, $4, 'doc-b', 'Doc B', 'IN', 'internal', 'policy://b', $5);`,
      [docA, docB, TENANT_A, TENANT_B, fakeHash],
    );
    await adminPool.query(
      `INSERT INTO public.policy_versions (id, tenant_id, document_id, version_number, status, content_hash, effective_from, approved_at)
       VALUES
         ($1, $3, $5, 1, 'approved', $7, '2026-01-01T00:00:00Z', '2025-12-20T00:00:00Z'),
         ($2, $4, $6, 1, 'approved', $7, '2026-01-01T00:00:00Z', '2025-12-20T00:00:00Z');`,
      [verA, verB, TENANT_A, TENANT_B, docA, docB, fakeHash],
    );
    await adminPool.query(
      `INSERT INTO public.policy_chunks (id, tenant_id, document_id, version_id, chunk_index, section_path, content, start_offset, end_offset, token_count)
       VALUES
         ($1, $3, $5, $7, 0, 'Retention', 'Consent records retained strictly for purpose duration.', 0, 54, 7),
         ($2, $4, $6, $8, 0, 'Secrets', 'Tenant B confidential encryption policy.', 0, 40, 5);`,
      [chunkA, chunkB, TENANT_A, TENANT_B, docA, docB, verA, verB],
    );
    await adminPool.query(
      `INSERT INTO public.policy_embeddings (tenant_id, chunk_id, version_id, embedding_model, embedding_version, embedding_dimension, embedding)
       VALUES
         ($1, $3, $5, 'vajra-local-hash', '1.0.0', 384, $7::vector),
         ($2, $4, $6, 'vajra-local-hash', '1.0.0', 384, $8::vector);`,
      [TENANT_A, TENANT_B, chunkA, chunkB, verA, verB, vecA, vecB],
    );

    // Cross-tenant composite FK rejected (Tenant A version pointing to Tenant B document).
    await expect(
      adminPool.query(
        `INSERT INTO public.policy_versions (tenant_id, document_id, version_number, status, content_hash, effective_from, approved_at)
         VALUES ($1, $2, 2, 'approved', $3, '2026-01-01T00:00:00Z', '2025-12-20T00:00:00Z');`,
        [TENANT_A, docB, fakeHash],
      ),
    ).rejects.toMatchObject({ code: '23503' });

    // Dimension mismatch CHECK rejected.
    await expect(
      adminPool.query(
        `INSERT INTO public.policy_embeddings (tenant_id, chunk_id, version_id, embedding_model, embedding_version, embedding_dimension, embedding)
         VALUES ($1, $2, $3, 'bad-model', '1.0.0', 128, $4::vector);`,
        [TENANT_A, chunkA, verA, vecA],
      ),
    ).rejects.toMatchObject({ code: '23514' });

    // app_runtime sees only Tenant A rows for FTS and pgvector cosine distance.
    await withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
      const fts = await client.query<{ id: string }>(
        `SELECT id FROM public.policy_chunks WHERE search_vector @@ plainto_tsquery('english', 'consent');`,
      );
      expect(fts.rows.map((r) => r.id)).toEqual([chunkA]);

      const vec = await client.query<{ chunk_id: string; dist: number }>(
        `SELECT chunk_id, (embedding <=> $1::vector)::float8 AS dist FROM public.policy_embeddings ORDER BY dist ASC;`,
        [vecA],
      );
      expect(vec.rows).toHaveLength(1);
      expect(vec.rows[0]?.chunk_id).toBe(chunkA);
      expect(vec.rows[0]?.dist).toBeCloseTo(0, 6);
    });

    // app_runtime is strictly SELECT-only on all 4 Lexicon tables (42501 on writes).
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `INSERT INTO public.policy_documents (tenant_id, slug, title, jurisdiction, source_uri, source_hash)
           VALUES ($1, 'rogue', 'Rogue', 'IN', 'policy://rogue', $2);`,
          [TENANT_A, fakeHash],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query("UPDATE public.policy_chunks SET content = 'tampered' WHERE id = $1;", [
          chunkA,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query('DELETE FROM public.policy_embeddings WHERE chunk_id = $1;', [chunkA]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Migration 008: data_principal_ref rejects non-pseudonym values (23514) and stays immutable under app_runtime (42501).
    await expect(
      adminPool.query(
        `INSERT INTO public.processing_requests (tenant_id, application_id, api_key_id, correlation_id, status, model, data_principal_ref)
         VALUES ($1, $2, $3, 'raw-principal', 'received', 'synthetic-model-v1', 'alice@example.test');`,
        [TENANT_A, APP_A, KEY_A],
      ),
    ).rejects.toMatchObject({ code: '23514' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `UPDATE public.processing_requests SET data_principal_ref = $1 WHERE id = $2;`,
          [`dp_v1_${'a'.repeat(64)}`, REQ_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Migration 009: allowed_purposes rejects empty/NULL elements (23514) and stays immutable under app_runtime (42501).
    await expect(
      adminPool.query(
        `UPDATE public.applications SET allowed_purposes = ARRAY['support_chat', ''] WHERE id = $1;`,
        [APP_A],
      ),
    ).rejects.toMatchObject({ code: '23514' });

    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `UPDATE public.applications SET allowed_purposes = ARRAY['rogue_purpose'] WHERE id = $1;`,
          [APP_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Migrations 011 & 012: app_runtime cannot assume checkpoint_runtime or access langgraph_checkpoint schema.
    await expect(appPool.query('SET ROLE checkpoint_runtime;')).rejects.toMatchObject({
      code: '42501',
    });
    await expect(
      appPool.query('SELECT count(*) FROM langgraph_checkpoint.checkpoints;'),
    ).rejects.toMatchObject({ code: '42501' });

    // Migration 013: approval_grants enforces digest CHECK (23514) and column immutability (42501).
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `UPDATE public.approval_grants SET payload_digest = 'tampered' WHERE tenant_id = $1;`,
          [TENANT_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Migrations 019-021: app_runtime remains SELECT-only on provider_policies; governance_admin
    // is strictly tenant-scoped via FORCE RLS and cannot access api_keys or ledger_events.
    await expect(
      withTenantTransaction(appPool, TENANT_A, ({ client }) =>
        client.query(
          `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, policy_version)
           VALUES ($1, $2, ARRAY['groq'], 'rogue');`,
          [TENANT_A, APP_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    const govPassword = crypto.randomBytes(16).toString('hex');
    await adminPool.query(`ALTER ROLE governance_admin WITH LOGIN PASSWORD '${govPassword}';`);
    const govUrl = new URL(container.getConnectionUri());
    govUrl.username = 'governance_admin';
    govUrl.password = govPassword;
    const govPool = new Pool({ connectionString: govUrl.toString(), max: 2 });
    try {
      // Can upsert own tenant's provider_policies & update allowed_purposes.
      await withTenantTransaction(govPool, TENANT_A, async ({ client }) => {
        const up = await client.query<{ policy_version: string }>(
          `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, allowed_fallback_providers, policy_version, enabled)
           VALUES ($1, $2, ARRAY['groq'], ARRAY['gemini'], 'gov-v1', true)
           ON CONFLICT (tenant_id, application_id) DO UPDATE SET policy_version = EXCLUDED.policy_version
           RETURNING policy_version;`,
          [TENANT_A, APP_A],
        );
        expect(up.rows[0]?.policy_version).toBe('gov-v1');

        const purp = await client.query<{ allowed_purposes: string[] }>(
          `UPDATE public.applications SET allowed_purposes = ARRAY['kyc_support'] WHERE id = $1 RETURNING allowed_purposes;`,
          [APP_A],
        );
        expect(purp.rows[0]?.allowed_purposes).toEqual(['kyc_support']);

        // Cannot modify Tenant B's application (RLS hides it -> 0 rows updated).
        const cross = await client.query(
          `UPDATE public.applications SET allowed_purposes = ARRAY['hacked'] WHERE id = $1 RETURNING id;`,
          [APP_B],
        );
        expect(cross.rows).toHaveLength(0);
      });

      // Cannot insert Tenant B policy under Tenant A context (42501 RLS WITH CHECK).
      await expect(
        withTenantTransaction(govPool, TENANT_A, ({ client }) =>
          client.query(
            `INSERT INTO public.provider_policies (tenant_id, application_id, allowed_providers, policy_version)
             VALUES ($1, $2, ARRAY['groq'], 'cross-v1');`,
            [TENANT_B, APP_B],
          ),
        ),
      ).rejects.toMatchObject({ code: '42501' });

      // Zero access to api_keys or ledger_events.
      await expect(govPool.query('SELECT count(*) FROM public.api_keys;')).rejects.toMatchObject({
        code: '42501',
      });
      await expect(
        govPool.query('SELECT count(*) FROM public.ledger_events;'),
      ).rejects.toMatchObject({ code: '42501' });
    } finally {
      await govPool.end();
    }
  });
});
