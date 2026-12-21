import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bootstrapDatabase, readPhase1SqlFile, withTenantTransaction } from '@vajra/database';
import {
  createLocalHashEmbeddingProvider,
  createPostgresLexiconIngestor,
  PolicyVersionConflictError,
} from '@vajra/lexicon';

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

describe('@vajra/lexicon PostgreSQL ingestion (Testcontainers)', () => {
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
      max: 2,
    });
    cleanupTasks.push(() => migrationPool.end());
    await bootstrapDatabase({ adminPool, migrationPool });

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'lex-a', 'Lex A'), ($2, 'lex-b', 'Lex B');`,
      [TENANT_A, TENANT_B],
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

  it('ingests parent-child chunks idempotently as migration_owner, rejects version tampering, and isolates reads', async () => {
    const ingestor = createPostgresLexiconIngestor({
      pool: migrationPool,
      embeddingProvider: createLocalHashEmbeddingProvider(),
      maxChildChars: 120,
      childOverlapChars: 20,
    });

    const payload = {
      tenantId: TENANT_A,
      slug: 'consent-policy',
      title: 'Consent Management Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/consent-v1.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'approved',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      approvedAt: '2025-12-20T00:00:00.000Z',
      content: `# Consent\n${'Explicit informed consent must be recorded before processing personal data. '.repeat(4)}`,
    };

    const first = await ingestor.ingestPolicy(payload);
    expect(first.created).toBe(true);
    expect(first.chunkCount).toBeGreaterThanOrEqual(3);
    expect(first.embeddingCount).toBe(first.chunkCount);

    // Repeating identical version is idempotent.
    const repeat = await ingestor.ingestPolicy(payload);
    expect(repeat.created).toBe(false);
    expect(repeat.versionId).toBe(first.versionId);

    // Mutating content under same version number fails closed.
    await expect(
      ingestor.ingestPolicy({ ...payload, content: '# Consent\nTampered policy body.' }),
    ).rejects.toBeInstanceOf(PolicyVersionConflictError);

    // Tenant A reads chunks/embeddings via app_runtime; Tenant B sees zero rows.
    await withTenantTransaction(appPool, TENANT_A, async ({ client }) => {
      const rows = await client.query('SELECT id FROM public.policy_chunks;');
      expect(rows.rows).toHaveLength(first.chunkCount);
    });
    await withTenantTransaction(appPool, TENANT_B, async ({ client }) => {
      const rows = await client.query('SELECT id FROM public.policy_chunks;');
      expect(rows.rows).toHaveLength(0);
    });
  });
});
