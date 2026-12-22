import path from 'node:path';
import { z } from 'zod';
import { createLogger, loadEnv } from '@vajra/config';
import {
  createDbPool,
  createPostgresDeletionRepository,
  DELETION_OUTBOX_JOB_TYPE,
} from '@vajra/database';
import { createPostgresLedgerRepository } from '@vajra/ledger';
import { executeDeletionSaga } from './deletion-saga.js';
import { drainTenantOutboxBatch } from './outbox-relay.js';
import { createPgBossDeletionQueue, type DeletionQueuePayload } from './pg-boss-queue.js';

const tenantIdListSchema = z.array(z.uuid());

function loadDotEnvIfPresent(): void {
  const candidates = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(import.meta.dirname, '../../../.env'),
  ];
  for (const envPath of candidates) {
    try {
      process.loadEnvFile(envPath);
      return;
    } catch (err) {
      if (typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT') {
        continue;
      }
      throw err;
    }
  }
}

function parseWorkerTenantIds(raw: string | undefined): string[] {
  if (raw === undefined || raw.trim().length === 0) {
    return [];
  }
  const items = raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  return [...new Set(tenantIdListSchema.parse(items))];
}

loadDotEnvIfPresent();
const env = loadEnv();
const logger = createLogger({ level: env.LOG_LEVEL, service: 'vajra-worker' });

const connectionString = env.WORKER_DATABASE_URL ?? env.DATABASE_URL;
const connectionSource =
  env.WORKER_DATABASE_URL !== undefined ? 'WORKER_DATABASE_URL' : 'DATABASE_URL';

if (connectionString === undefined) {
  logger.error('WORKER_DATABASE_URL (or DATABASE_URL) is required for @vajra/worker.');
  process.exit(1);
}

let tenantIds: string[];
try {
  tenantIds = parseWorkerTenantIds(env.WORKER_TENANT_IDS);
} catch {
  logger.error('WORKER_TENANT_IDS must be a comma-separated list of valid UUIDs.');
  process.exit(1);
}

const pool = createDbPool({ connectionString, max: env.DB_POOL_MAX });
const deletionRepository = createPostgresDeletionRepository(pool);
const ledgerRepository = createPostgresLedgerRepository(pool);
const queueHandle = await createPgBossDeletionQueue({ connectionString });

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

let stopping = false;
const isStopping = (): boolean => stopping;
let activeDrain: Promise<void> | null = null;
let pollTimer: NodeJS.Timeout | undefined;

const pollOnce = (): void => {
  if (isStopping() || activeDrain !== null || tenantIds.length === 0) {
    return;
  }
  activeDrain = (async () => {
    for (const tenantId of tenantIds) {
      if (isStopping()) break;
      try {
        const result = await drainTenantOutboxBatch({
          tenantId,
          deletionRepository,
          queue: queueHandle.queue,
        });
        if (result.scanned > 0) {
          logger.info(
            {
              tenantId,
              scanned: result.scanned,
              dispatched: result.dispatched,
              failed: result.failed,
            },
            'outbox_relay_batch_drained',
          );
        }
      } catch (err) {
        logger.error(
          {
            tenantId,
            errorName: err instanceof Error ? err.name : 'UnknownError',
          },
          'outbox_relay_batch_error',
        );
      }
    }
  })().finally(() => {
    activeDrain = null;
  });
};

if (tenantIds.length > 0) {
  pollOnce();
  pollTimer = setInterval(pollOnce, env.WORKER_OUTBOX_POLL_INTERVAL_MS);
} else {
  logger.warn(
    'WORKER_TENANT_IDS is unset; outbox polling relay is disabled (listening on pg-boss queue only).',
  );
}

logger.info(
  {
    service: 'vajra-worker',
    queue: DELETION_OUTBOX_JOB_TYPE,
    connectionSource,
    outboxRelayEnabled: tenantIds.length > 0,
    outboxTenantCount: tenantIds.length,
    outboxPollIntervalMs: env.WORKER_OUTBOX_POLL_INTERVAL_MS,
  },
  'vajra_worker_started',
);

const shutdown = (signal: string): void => {
  if (stopping) return;
  stopping = true;
  if (pollTimer !== undefined) {
    clearInterval(pollTimer);
  }
  logger.info({ signal }, 'vajra_worker_shutting_down');
  (activeDrain ?? Promise.resolve())
    .then(() => Promise.all([queueHandle.stop(), pool.end()]))
    .then(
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
