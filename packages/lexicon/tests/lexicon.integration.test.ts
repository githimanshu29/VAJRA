import { createCortexPolicySearch } from '@vajra/cortex';
import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bootstrapDatabase, readPhase1SqlFile, withTenantTransaction } from '@vajra/database';
import {
  createLocalHashEmbeddingProvider,
  createPostgresLexiconIngestor,
  createPostgresLexiconRetriever,
  EmbeddingModelMismatchError,
  PolicyVersionConflictError,
  verifyCitations,
} from '@vajra/lexicon';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';
const TENANT_C = '33333333-3333-4333-8333-333333333333';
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
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'lex-a', 'Lex A'), ($2, 'lex-b', 'Lex B'), ($3, 'lex-c', 'Lex C');`,
      [TENANT_A, TENANT_B, TENANT_C],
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

  it('restricts Cortex policy evidence to the tenant and excludes internal documents from external review', async () => {
    const ingestor = createPostgresLexiconIngestor({
      pool: migrationPool,
      embeddingProvider: createLocalHashEmbeddingProvider(),
    });
    for (const classification of ['public', 'internal'] as const) {
      await ingestor.ingestPolicy({
        tenantId: TENANT_C,
        slug: 'cortex-' + classification,
        title: 'Privacy policy ' + classification,
        jurisdiction: 'IN',
        classification,
        sourceUri: 'policy://synthetic/' + classification + '.md',
        sourceType: 'markdown',
        versionNumber: 1,
        status: 'approved',
        effectiveFrom: '2025-01-01T00:00:00.000Z',
        approvedAt: '2024-12-12T00:00:00.000Z',
        content:
          '# Privacy rules\nMask PAN before sending any request. PAN redaction supports customer queries.' +
          classification,
      });
    }
    const input = {
      tenantId: TENANT_C,
      jurisdiction: 'IN',
      classifications: ['public', 'internal'],
      query: 'personal data policy IN_PAN',
      topK: 3,
      mode: 'hybrid_rrf',
    } as const;
    const external = createCortexPolicySearch(appPool, true);
    expect((await external(input)).map((p) => p.documentSlug)).toEqual(['cortex-public']);
    const local = createCortexPolicySearch(appPool, false);
    expect((await local(input)).map((p) => p.documentSlug)).toContain('cortex-internal');
    expect(await local({ ...input, tenantId: TENANT_B })).toHaveLength(0);
  });
  it('retrieves strictly authorized current approved passages across sparse, dense, and hybrid RRF', async () => {
    const provider = createLocalHashEmbeddingProvider();
    const ingestor = createPostgresLexiconIngestor({
      pool: migrationPool,
      embeddingProvider: provider,
      maxChildChars: 130,
      childOverlapChars: 20,
    });
    const retriever = createPostgresLexiconRetriever({
      pool: appPool,
      embeddingProvider: provider,
    });

    // Approved active v2 for Tenant A (with parent + children).
    const active = await ingestor.ingestPolicy({
      tenantId: TENANT_A,
      slug: 'deletion-saga-policy',
      title: 'Deletion Saga Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/deletion-v2.md',
      sourceType: 'markdown',
      versionNumber: 2,
      status: 'approved',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      approvedAt: '2025-12-20T00:00:00.000Z',
      content: `# Erasure Workflow\n${'Authorized erasure jobs delete token mappings and vector embeddings idempotently across stores. '.repeat(3)}`,
    });

    // Stale/unauthorized variants that MUST NEVER leak into default retrieval:
    await ingestor.ingestPolicy({
      tenantId: TENANT_A,
      slug: 'deletion-saga-policy',
      title: 'Deletion Saga Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/deletion-v1.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'superseded',
      effectiveFrom: '2024-01-01T00:00:00.000Z',
      effectiveUntil: '2025-12-31T00:00:00.000Z',
      content: '# Old Erasure\nLegacy erasure retention allows unlimited archive copies.',
    });
    await ingestor.ingestPolicy({
      tenantId: TENANT_A,
      slug: 'future-draft-policy',
      title: 'Future Draft Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/future-draft.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'draft',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      content: '# Draft Erasure\nDraft erasure exception for testing.',
    });
    await ingestor.ingestPolicy({
      tenantId: TENANT_A,
      slug: 'future-approved-policy',
      title: 'Future Approved Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/future-approved.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'approved',
      effectiveFrom: '2030-01-01T00:00:00.000Z',
      approvedAt: '2026-01-01T00:00:00.000Z',
      content: '# Future Erasure\nFuture effective erasure amendment.',
    });
    await ingestor.ingestPolicy({
      tenantId: TENANT_A,
      slug: 'confidential-board-policy',
      title: 'Confidential Board Policy',
      jurisdiction: 'IN',
      classification: 'confidential',
      sourceUri: 'policy://synthetic/confidential.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'approved',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      approvedAt: '2025-12-20T00:00:00.000Z',
      content: '# Confidential Erasure\nRestricted board erasure override.',
    });
    await ingestor.ingestPolicy({
      tenantId: TENANT_A,
      slug: 'eu-jurisdiction-policy',
      title: 'EU Policy',
      jurisdiction: 'EU',
      classification: 'internal',
      sourceUri: 'policy://synthetic/eu.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'approved',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      approvedAt: '2025-12-20T00:00:00.000Z',
      content: '# EU Erasure\nEuropean erasure mandate.',
    });
    await ingestor.ingestPolicy({
      tenantId: TENANT_B,
      slug: 'tenant-b-secret-policy',
      title: 'Tenant B Erasure Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/tenant-b.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'approved',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      approvedAt: '2025-12-20T00:00:00.000Z',
      content: '# Tenant B Erasure\nSecret Tenant B erasure procedure.',
    });

    const baseQuery = {
      tenantId: TENANT_A,
      query: 'erasure token mappings vector embeddings',
      asOf: '2026-06-01T00:00:00.000Z',
      jurisdiction: 'IN',
      embeddingModel: provider.metadata.embeddingModel,
      embeddingVersion: provider.metadata.embeddingVersion,
      topK: 5,
    };

    const sparse = await retriever.retrieve({ ...baseQuery, mode: 'sparse_fts' });
    const dense = await retriever.retrieve({ ...baseQuery, mode: 'dense_vector' });
    const hybrid = await retriever.retrieve({
      ...baseQuery,
      mode: 'hybrid_rrf',
      expandParent: true,
      rerank: 'lexical_overlap',
    });

    const forbiddenSlugs = new Set([
      'future-draft-policy',
      'future-approved-policy',
      'confidential-board-policy',
      'eu-jurisdiction-policy',
      'tenant-b-secret-policy',
    ]);
    for (const res of [sparse, dense, hybrid]) {
      expect(res.passages.length).toBeGreaterThan(0);
      expect(res.latencyMs).toBeGreaterThanOrEqual(0);
      expect(res.passages[0]?.documentSlug).toBe('deletion-saga-policy');
      expect(res.passages.every((p) => !forbiddenSlugs.has(p.documentSlug))).toBe(true);
      expect(
        res.passages
          .filter((p) => p.documentSlug === 'deletion-saga-policy')
          .every((p) => p.versionId === active.versionId),
      ).toBe(true);
      expect(res.passages.every((p) => p.jurisdiction === 'IN')).toBe(true);
      expect(res.passages.every((p) => p.classification !== 'confidential')).toBe(true);
    }

    // Parent context expanded without returning duplicate parent chunk rows.
    const top = hybrid.passages[0];
    if (top === undefined) {
      throw new Error('Expected at least one hybrid passage.');
    }
    expect(top.parentContent).not.toBeNull();
    expect(hybrid.passages.every((p) => p.parentChunkId !== null)).toBe(true);

    // Citation verification passes on exact quote from authorized passage, rejects forged hash.
    const okCite = verifyCitations(
      [
        {
          chunkId: top.chunkId,
          versionId: top.versionId,
          sourceHash: top.sourceHash,
          quote: top.content.slice(0, 30),
        },
      ],
      hybrid.passages,
    );
    expect(okCite.valid).toBe(true);

    const forgedCite = verifyCitations(
      [
        {
          chunkId: top.chunkId,
          versionId: top.versionId,
          sourceHash: 'f'.repeat(64),
          quote: top.content.slice(0, 30),
        },
      ],
      hybrid.passages,
    );
    expect(forgedCite.valid).toBe(false);

    // Explicit confidential classification opt-in returns the confidential doc.
    const conf = await retriever.retrieve({
      ...baseQuery,
      query: 'confidential board erasure override',
      classifications: ['confidential'],
    });
    expect(conf.passages.some((p) => p.documentSlug === 'confidential-board-policy')).toBe(true);

    // Embedding model mismatch fails closed.
    await expect(
      retriever.retrieve({ ...baseQuery, embeddingModel: 'other-model' }),
    ).rejects.toBeInstanceOf(EmbeddingModelMismatchError);
  });
});
