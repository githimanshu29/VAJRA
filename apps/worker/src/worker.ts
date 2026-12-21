import { createLogger, loadEnv } from '@vajra/config';
import {
  createDbPool,
  createPostgresDeletionRepository,
  DELETION_OUTBOX_JOB_TYPE,
} from '@vajra/database';
import { createPostgresLedgerRepository } from '@vajra/ledger';
import { executeDeletionSaga } from './deletion-saga.js';
import { createPgBossDeletionQueue, type DeletionQueuePayload } from './pg-boss-queue.js';

const env = loadEnv();
const logger = createLogger({ level: env.LOG_LEVEL, service: 'vajra-worker' });

if (env.DATABASE_URL === undefined) {
  logger.error('DATABASE_URL is required for @vajra/worker.');
  process.exit(1);
}

const pool = createDbPool({ connectionString: env.DATABASE_URL, max: env.DB_POOL_MAX });
const deletionRepository = createPostgresDeletionRepository(pool);
const ledgerRepository = createPostgresLedgerRepository(pool);
const queueHandle = await createPgBossDeletionQueue({ connectionString: env.DATABASE_URL });

await queueHandle.boss.work<DeletionQueuePayload>(DELETION_OUTBOX_JOB_TYPE, async (jobs) => {
  for (const job of jobs) {
    const res = await executeDeletionSaga({
      tenantId: job.data.tenantId,
      jobId: job.data.deletionJobId,
      deletionRepository,
      ledgerRepository,
    });
    logger.info(
      {
        jobId: res.job.id,
        tenantId: res.job.tenantId,
        status: res.job.status,
        replayedNoOp: res.replayedNoOp,
      },
      'deletion_saga_processed',
    );
    if (
      res.job.status === 'partial' ||
      res.job.status === 'failed' ||
      res.job.status === 'dead_letter'
    ) {
      throw new Error(`Deletion saga incomplete: ${res.job.status}`);
    }
  }
});

logger.info({ service: 'vajra-worker', queue: DELETION_OUTBOX_JOB_TYPE }, 'vajra_worker_started');

const shutdown = (signal: string): void => {
  logger.info({ signal }, 'vajra_worker_shutting_down');
  Promise.all([queueHandle.stop(), pool.end()]).then(
    () => {
      logger.info({ signal }, 'vajra_worker_stopped');
    },
    (err: unknown) => {
      logger.error(
        { errorName: err instanceof Error ? err.name : 'UnknownError' },
        'vajra_worker_shutdown_error',
      );
      process.exitCode = 1;
    },
  );
};

process.on('SIGINT', () => {
  shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  shutdown('SIGTERM');
});
