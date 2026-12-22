import { describe, expect, it, vi } from 'vitest';
import { createInMemoryDeletionRepository } from '@vajra/database';
import { createInMemoryLedgerRepository, verifyLedgerIntegrity } from '@vajra/ledger';
import {
  drainTenantOutboxBatch,
  executeDeletionSaga,
  type TokenMappingDeleter,
} from '@vajra/worker';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_A = 'aaaa1111-1111-4111-8111-111111111111';
const PRINCIPAL_HASH = `dp_v1_${'a'.repeat(64)}`;

describe('@vajra/worker deletion saga, outbox relay, retries, and dead-lettering', () => {
  it('handles partial failure -> retry -> completed idempotently with Ledger evidence and no false provider claim', async () => {
    const repo = createInMemoryDeletionRepository();
    const ledger = createInMemoryLedgerRepository();

    const created = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-del-1',
      traceId: 'b'.repeat(32),
      idempotencyKey: 'del-key-1',
      dataPrincipalRef: PRINCIPAL_HASH,
      reasonCode: 'data_principal_erasure',
      maxAttempts: 3,
    });
    expect(created.created).toBe(true);
    if (!created.created) return;

    // Duplicate idempotency key with same principal replays existing job.
    const replay = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-del-2',
      idempotencyKey: 'del-key-1',
      dataPrincipalRef: PRINCIPAL_HASH,
      reasonCode: 'data_principal_erasure',
    });
    expect(replay.created).toBe(false);
    if (!replay.created) {
      expect(replay.matched).toBe(true);
    }

    // Mismatched principal on same key conflicts.
    const mismatch = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-del-3',
      idempotencyKey: 'del-key-1',
      dataPrincipalRef: `dp_v1_${'c'.repeat(64)}`,
      reasonCode: 'data_principal_erasure',
    });
    expect(mismatch.created).toBe(false);
    if (!mismatch.created) {
      expect(mismatch.matched).toBe(false);
    }

    // Attempt 1: Vault mapping deleter fails transiently -> job status becomes 'partial'.
    let tokenDeleteCalls = 0;
    const flakyDeleter: TokenMappingDeleter = {
      deleteByPrincipalRef: () => {
        tokenDeleteCalls += 1;
        if (tokenDeleteCalls === 1) return Promise.reject(new Error('vault_timeout'));
        return Promise.resolve(2);
      },
    };
    const r1 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: ledger,
      tokenMappingDeleter: flakyDeleter,
    });
    expect(r1.job.status).toBe('partial');
    expect(r1.job.providerDeletionClaimed).toBe(false);
    expect(r1.job.stepResults['delete_token_mappings']?.status).toBe('failed');
    expect(r1.job.stepResults['provider_side_erasure']?.status).toBe('not_supported_by_provider');

    // Attempt 2: Transient error cleared -> resumes and completes cleanly!
    const r2 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: ledger,
      tokenMappingDeleter: flakyDeleter,
    });
    expect(r2.job.status).toBe('completed');
    expect(r2.replayedNoOp).toBe(false);
    expect(r2.job.stepResults['delete_token_mappings']?.affectedCount).toBe(2);

    // Attempt 3: Replaying completed job is a strict no-op (zero duplicate destructive calls).
    const r3 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: ledger,
      tokenMappingDeleter: flakyDeleter,
    });
    expect(r3.replayedNoOp).toBe(true);
    expect(tokenDeleteCalls).toBe(2);

    const ledgerCheck = await verifyLedgerIntegrity({
      events: await ledger.listAllEvents(TENANT_A),
      anchors: [],
    });
    expect(ledgerCheck.intact).toBe(true);
    expect(ledgerCheck.verifiedEventCount).toBe(2);
  });

  it('transitions jobs and outbox rows to dead_letter after maxAttempts', async () => {
    const repo = createInMemoryDeletionRepository();
    const created = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-dlq',
      idempotencyKey: 'dlq-key-1',
      dataPrincipalRef: PRINCIPAL_HASH,
      reasonCode: 'data_principal_erasure',
      maxAttempts: 2,
    });
    if (!created.created) return;

    const alwaysFail: TokenMappingDeleter = {
      deleteByPrincipalRef: () => Promise.reject(new Error('permanent_vault_err')),
    };
    const first = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      tokenMappingDeleter: alwaysFail,
    });
    expect(first.job.status).toBe('partial');

    const second = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      tokenMappingDeleter: alwaysFail,
    });
    expect(second.job.status).toBe('dead_letter');

    // Outbox relay failure backoff + dispatch test.
    const failingQueue = { enqueue: vi.fn(() => Promise.reject(new Error('queue_down'))) };
    const drainedFail = await drainTenantOutboxBatch({
      tenantId: TENANT_A,
      deletionRepository: repo,
      queue: failingQueue,
      baseBackoffMs: 1_000,
    });
    expect(drainedFail).toEqual({ scanned: 1, dispatched: 0, failed: 1 });
  });
});
