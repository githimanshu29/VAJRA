import crypto from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { bootstrapDatabase, readPhase1SqlFile } from '@vajra/database';
import {
  createLocalHashEmbeddingProvider,
  createPostgresLexiconIngestor,
  createPostgresLexiconRetriever,
} from '@vajra/lexicon';
import {
  LEXICON_CORPUS_V1_POLICIES,
  LEXICON_TENANT_A,
  LEXICON_TENANT_B,
} from '../datasets/lexicon-corpus-v1.js';
import { evaluateLexiconBaseline, loadLexiconBaseline } from '../evals/baseline-gates.js';
import { runLexiconAblation } from '../evals/lexicon-ablation.js';

const { Pool } = pg;
const PGVECTOR_IMAGE = process.env['VAJRA_TEST_PG_IMAGE'] ?? 'pgvector/pgvector:0.8.7-pg17';

function buildRoleUri(baseUri: string, user: string, password: string): string {
  const url = new URL(baseUri);
  url.username = user;
  url.password = password;
  return url.toString();
}

const cleanupTasks: Array<() => Promise<unknown>> = [];
let container: StartedPostgreSqlContainer | undefined;

try {
  container = await new PostgreSqlContainer(PGVECTOR_IMAGE).start();
  const activeContainer = container;
  cleanupTasks.push(() => activeContainer.stop());

  const baseUri = activeContainer.getConnectionUri();
  const migrationPassword = crypto.randomBytes(16).toString('hex');
  const appPassword = crypto.randomBytes(16).toString('hex');

  const adminPool = new Pool({ connectionString: baseUri, max: 2 });
  cleanupTasks.push(() => adminPool.end());
  await adminPool.query(await readPhase1SqlFile('000_extensions.sql'));
  await adminPool.query(await readPhase1SqlFile('001_roles.sql'));
  await adminPool.query(`ALTER ROLE migration_owner WITH LOGIN PASSWORD '${migrationPassword}';`);
  await adminPool.query(`ALTER ROLE app_runtime WITH LOGIN PASSWORD '${appPassword}';`);

  const migrationPool = new Pool({
    connectionString: buildRoleUri(baseUri, 'migration_owner', migrationPassword),
    max: 2,
  });
  cleanupTasks.push(() => migrationPool.end());
  await bootstrapDatabase({ adminPool, migrationPool });

  await adminPool.query(
    `INSERT INTO public.tenants (id, slug, display_name) VALUES
      ($1, 'lex-eval-a', 'Lex Eval A'),
      ($2, 'lex-eval-b', 'Lex Eval B');`,
    [LEXICON_TENANT_A, LEXICON_TENANT_B],
  );

  const appPool = new Pool({
    connectionString: buildRoleUri(baseUri, 'app_runtime', appPassword),
    max: 2,
  });
  cleanupTasks.push(() => appPool.end());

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
  const baseline = await loadLexiconBaseline();
  const baselineGate = evaluateLexiconBaseline(report, baseline);

  console.log(JSON.stringify({ report, baselineGate }, null, 2));

  if (!baselineGate.passed) {
    for (const violation of baselineGate.violations) {
      console.error(`Lexicon baseline violation: ${violation}`);
    }
    process.exitCode = 1;
  }
} finally {
  while (cleanupTasks.length > 0) {
    const cleanup = cleanupTasks.pop();
    if (cleanup !== undefined) {
      await cleanup();
    }
  }
}
