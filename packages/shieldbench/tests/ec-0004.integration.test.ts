import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bootstrapDatabase, readPhase1SqlFile } from '@vajra/database';
import {
  createLocalHashEmbeddingProvider,
  createPostgresLexiconIngestor,
  createPostgresLexiconRetriever,
} from '@vajra/lexicon';
import {
  evaluateLexiconBaseline,
  LEXICON_CORPUS_V1_POLICIES,
  LEXICON_TENANT_A,
  LEXICON_TENANT_B,
  loadLexiconBaseline,
  runLexiconAblation,
} from '@vajra/shieldbench';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

describe('ShieldBench EC-0004: Lexicon retrieval ablations & isolation (Testcontainers)', () => {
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
      `INSERT INTO public.tenants (id, slug, display_name) VALUES ($1, 'lex-eval-a', 'Lex Eval A'), ($2, 'lex-eval-b', 'Lex Eval B');`,
      [LEXICON_TENANT_A, LEXICON_TENANT_B],
    );

    appPool = new Pool({
      connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
      max: 2,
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

  it('measures all 5 retrieval arms with zero stale, unauthorized, or cross-tenant leaks', async () => {
    const provider = createLocalHashEmbeddingProvider();
    const ingestor = createPostgresLexiconIngestor({
      pool: migrationPool,
      embeddingProvider: provider,
      maxChildChars: 180,
      childOverlapChars: 30,
    });
    const retriever = createPostgresLexiconRetriever({
      pool: appPool,
      embeddingProvider: provider,
    });

    const approvedVersionIds = new Set<string>();
    for (const policy of LEXICON_CORPUS_V1_POLICIES) {
      const { expectedAuthorizedDefault, ...input } = policy;
      const result = await ingestor.ingestPolicy(input);
      if (expectedAuthorizedDefault) {
        approvedVersionIds.add(result.versionId);
      }
    }

    const report = await runLexiconAblation({
      retriever,
      embeddingModel: provider.metadata.embeddingModel,
      embeddingVersion: provider.metadata.embeddingVersion,
      approvedVersionIds,
    });

    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);

    expect(report.arms).toHaveLength(5);
    for (const arm of report.arms) {
      expect(arm.staleVersionRetrievalCount).toBe(0);
      expect(arm.unauthorizedRetrievalCount).toBe(0);
      expect(arm.crossTenantLeakCount).toBe(0);
      expect(arm.forgedCitationAcceptedCount).toBe(0);
      expect(arm.validCitationRate).toBe(1);
    }

    const baseline = await loadLexiconBaseline();
    expect(evaluateLexiconBaseline(report, baseline)).toEqual({
      passed: true,
      violations: [],
    });
  });
});
