import { createPostgresApiKeyLookupRepository, createVerifiedKeyCache } from '@vajra/auth';
import { createLogger, loadEnv } from '@vajra/config';
import { createDbPool, createPostgresSentinelRepository } from '@vajra/database';
import { PiiInspectionPool } from '@vajra/pii-engine';
import { createApp, SERVICE_NAME, SERVICE_VERSION } from './app.js';

const env = loadEnv();
const logger = createLogger({
  level: env.LOG_LEVEL,
  service: SERVICE_NAME,
});

const pool =
  env.DATABASE_URL !== undefined
    ? createDbPool({ connectionString: env.DATABASE_URL, max: env.DB_POOL_MAX })
    : undefined;

const authCache =
  env.AUTH_CACHE_TTL_MS > 0
    ? createVerifiedKeyCache({
        ttlMs: env.AUTH_CACHE_TTL_MS,
        maxEntries: env.AUTH_CACHE_MAX_ENTRIES,
      })
    : undefined;

const inspectionPool = new PiiInspectionPool({
  size: env.PII_WORKER_POOL_SIZE,
  maxQueueSize: env.PII_WORKER_QUEUE_SIZE,
  taskTimeoutMs: env.PII_WORKER_TIMEOUT_MS,
  maxInspectionChars: env.MAX_INSPECTION_CHARS,
});

const app = createApp({
  logger,
  bodyLimit: env.REQUEST_BODY_LIMIT,
  trustProxy: env.TRUST_PROXY,
  rateLimitWindowMs: env.RATE_LIMIT_WINDOW_MS,
  rateLimitMaxRequests: env.RATE_LIMIT_MAX_REQUESTS,
  rateLimitTenantMaxRequests: env.RATE_LIMIT_TENANT_MAX_REQUESTS,
  rateLimitApiKeyMaxRequests: env.RATE_LIMIT_API_KEY_MAX_REQUESTS,
  maxConcurrentRequests: env.MAX_CONCURRENT_REQUESTS,
  maxInspectionChars: env.MAX_INSPECTION_CHARS,
  inspectionPool,
  ...(env.PRINCIPAL_REF_SECRET !== undefined
    ? { principalRefSecret: Buffer.from(env.PRINCIPAL_REF_SECRET, 'utf8') }
    : {}),
  ...(pool !== undefined
    ? {
        auth: {
          repository: createPostgresApiKeyLookupRepository(pool),
          ...(authCache !== undefined ? { cache: authCache } : {}),
        },
        repository: createPostgresSentinelRepository(pool),
        readinessChecks: {
          database: async () => {
            await pool.query('SELECT 1');
            return true;
          },
        },
      }
    : {
        readinessChecks: {
          database: () => false,
        },
      }),
});

const server = app.listen(env.PORT, env.HOST, () => {
  logger.info(
    {
      host: env.HOST,
      port: env.PORT,
      nodeEnv: env.NODE_ENV,
      version: SERVICE_VERSION,
      databaseConfigured: pool !== undefined,
    },
    'vajra_sentinel_started',
  );
});

function shutdown(signal: string): void {
  logger.info({ signal }, 'vajra_sentinel_shutting_down');
  server.close((err) => {
    const finish = (): void => {
      if (err !== undefined) {
        logger.error({ errorName: err.name }, 'vajra_sentinel_shutdown_error');
        process.exitCode = 1;
        return;
      }
      logger.info({ signal }, 'vajra_sentinel_stopped');
    };

    const cleanupTasks: Promise<unknown>[] = [inspectionPool.close()];
    if (pool !== undefined) {
      cleanupTasks.push(pool.end());
    }
    Promise.all(cleanupTasks).then(finish, (poolErr: unknown) => {
      logger.error(
        { errorName: poolErr instanceof Error ? poolErr.name : 'UnknownError' },
        'vajra_pool_shutdown_error',
      );
      process.exitCode = 1;
    });
  });
}

process.on('SIGINT', () => {
  shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  shutdown('SIGTERM');
});
