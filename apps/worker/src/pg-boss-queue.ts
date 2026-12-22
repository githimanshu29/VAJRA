import { PgBoss } from 'pg-boss';
import type { OutboxEventRecord } from '@vajra/shared-types';
import { DELETION_OUTBOX_JOB_TYPE } from '@vajra/database';
import type { OutboxJobQueue } from './outbox-relay.js';

export const DELETION_DLQ_NAME = `${DELETION_OUTBOX_JOB_TYPE}.dead_letter`;

export interface DeletionQueuePayload {
  readonly tenantId: string;
  readonly deletionJobId: string;
  readonly traceId: string | null;
}

/**
 * Wraps `pg-boss` v12 with explicit queue + dead-letter queue creation and singleton
 * idempotency keys so duplicate outbox dispatches cannot double-run destructive work.
 */
export async function createPgBossDeletionQueue(options: {
  readonly connectionString: string;
  readonly schema?: string | undefined;
}): Promise<{
  readonly boss: PgBoss;
  readonly queue: OutboxJobQueue;
  stop(): Promise<void>;
}> {
  const boss = new PgBoss({
    connectionString: options.connectionString,
    ...(options.schema !== undefined ? { schema: options.schema } : {}),
  });
  await boss.start();
  await boss.createQueue(DELETION_DLQ_NAME);
  await boss.createQueue(DELETION_OUTBOX_JOB_TYPE, {
    deadLetter: DELETION_DLQ_NAME,
    retryLimit: 3,
    retryDelay: 5,
    retryBackoff: true,
  });

  const queue: OutboxJobQueue = {
    async enqueue(event: OutboxEventRecord): Promise<void> {
      const payload: DeletionQueuePayload = {
        tenantId: event.tenantId,
        deletionJobId: event.aggregateId,
        traceId: event.traceId,
      };
      await boss.send(DELETION_OUTBOX_JOB_TYPE, payload, {
        singletonKey: `${event.tenantId}:${event.aggregateId}`,
        deadLetter: DELETION_DLQ_NAME,
      });
    },
  };

  return {
    boss,
    queue,
    stop: async () => {
      await boss.stop({ graceful: true });
    },
  };
}
