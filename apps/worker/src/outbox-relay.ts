import type { DeletionRepository } from '@vajra/database';
import type { OutboxEventRecord } from '@vajra/shared-types';

export interface OutboxJobQueue {
  enqueue(event: OutboxEventRecord): Promise<void>;
}

export interface DrainOutboxResult {
  readonly scanned: number;
  readonly dispatched: number;
  readonly failed: number;
}

/**
 * Drains pending transactional outbox rows for a tenant into the queue (pg-boss or mock).
 * Uses bounded exponential backoff and transitions exhausted rows to `dead_letter`.
 */
export async function drainTenantOutboxBatch(input: {
  readonly tenantId: string;
  readonly deletionRepository: DeletionRepository;
  readonly queue: OutboxJobQueue;
  readonly limit?: number | undefined;
  readonly baseBackoffMs?: number | undefined;
}): Promise<DrainOutboxResult> {
  const pending = await input.deletionRepository.listPendingOutboxEvents(
    input.tenantId,
    input.limit ?? 25,
  );
  let dispatched = 0;
  let failed = 0;
  const baseBackoffMs = input.baseBackoffMs ?? 5_000;

  for (const event of pending) {
    try {
      await input.queue.enqueue(event);
      await input.deletionRepository.markOutboxDispatched(input.tenantId, event.id);
      dispatched += 1;
    } catch (err) {
      failed += 1;
      const attempts = event.attempts + 1;
      const delayMs = Math.min(300_000, baseBackoffMs * 2 ** Math.min(attempts, 6));
      await input.deletionRepository.markOutboxFailed({
        tenantId: input.tenantId,
        eventId: event.id,
        attempts,
        maxAttempts: event.maxAttempts,
        errorCode: err instanceof Error ? err.name : 'enqueue_error',
        nextAttemptAt: new Date(Date.now() + delayMs),
      });
    }
  }

  return { scanned: pending.length, dispatched, failed };
}
