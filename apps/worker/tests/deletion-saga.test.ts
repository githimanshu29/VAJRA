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
    expect(r1.job.completedAt).toBeNull();
    expect(r1.job.lastErrorCode).toBe('token_mapping_delete_failed');
    expect(r1.job.providerDeletionClaimed).toBe(false);
    expect(r1.job.stepResults['validate_authority']?.status).toBe('completed');
    expect(r1.job.stepResults['validate_authority']?.detail).toContain('pseudonymized');
    expect(r1.job.stepResults['anonymize_processing_requests']?.status).toBe('completed');
    expect(r1.job.stepResults['anonymize_processing_requests']?.detail).toContain(
      '0 processing_requests',
    );
    expect(r1.job.stepResults['vector_embeddings']?.status).toBe('skipped_not_applicable');
    expect(r1.job.stepResults['vector_embeddings']?.detail).toContain('Lexicon');
    expect(r1.job.stepResults['delete_token_mappings']?.status).toBe('failed');
    expect(r1.job.stepResults['delete_token_mappings']?.detail).toContain('retry scheduled');
    expect(r1.job.stepResults['expire_caches']?.status).toBe('skipped_not_applicable');
    expect(r1.job.stepResults['expire_caches']?.detail).toContain('cache invalidator');
    expect(r1.job.stepResults['delete_consent_records']?.status).toBe('completed');
    expect(r1.job.stepResults['delete_consent_records']?.detail).toContain('consent_records');
    expect(r1.job.stepResults['provider_side_erasure']?.status).toBe('not_supported_by_provider');
    expect(r1.job.stepResults['provider_side_erasure']?.detail).toContain('NOT claimed');

    // Attempt 2: Transient error cleared -> resumes and completes cleanly!
    const r2 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: ledger,
      tokenMappingDeleter: flakyDeleter,
    });
    expect(r2.job.status).toBe('completed');
    expect(r2.job.completedAt).not.toBeNull();
    expect(r2.job.lastErrorCode).toBeNull();
    expect(r2.replayedNoOp).toBe(false);
    expect(r2.job.stepResults['delete_token_mappings']?.affectedCount).toBe(2);
    expect(r2.job.stepResults['delete_token_mappings']?.detail).toContain('Deleted 2');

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

    const ledgerEvents = await ledger.listAllEvents(TENANT_A);
    expect(ledgerEvents[0]?.eventType).toBe('deletion.partial');
    expect(ledgerEvents[0]?.actorType).toBe('worker');
    expect(ledgerEvents[0]?.metadata).toMatchObject({
      deletionJobId: created.job.id,
      dataPrincipalRef: PRINCIPAL_HASH,
      attempts: 1,
      providerDeletionClaimed: false,
      lastErrorCode: 'token_mapping_delete_failed',
    });
    expect(ledgerEvents[1]?.eventType).toBe('deletion.completed');
    expect(ledgerEvents[1]?.metadata).toMatchObject({
      attempts: 2,
      providerDeletionClaimed: false,
      lastErrorCode: null,
    });
    const ledgerCheck = await verifyLedgerIntegrity({
      events: ledgerEvents,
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

  it('throws on missing job and records partial/failed steps for anonymize, cache, and consent', async () => {
    const repo = createInMemoryDeletionRepository();
    await expect(
      executeDeletionSaga({
        tenantId: TENANT_A,
        jobId: '99999999-9999-4999-8999-999999999999',
        deletionRepository: repo,
      }),
    ).rejects.toThrow(/Deletion job not found/);

    const created = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-extra',
      idempotencyKey: 'extra-key-1',
      dataPrincipalRef: PRINCIPAL_HASH,
      reasonCode: 'data_principal_erasure',
      maxAttempts: 3,
    });
    if (!created.created) return;

    const evidencePayloads: Array<{
      tenantId: string;
      dataPrincipalRef: string;
      purpose: string;
      eventType: string;
      sourceRef: string;
    }> = [];
    const progressStatuses: string[] = [];
    const wrappedUpdate = async (upd: Parameters<typeof repo.updateJobProgress>[0]) => {
      progressStatuses.push(upd.status);
      return repo.updateJobProgress(upd);
    };
    const flakyRepo = {
      ...repo,
      updateJobProgress: wrappedUpdate,
      anonymizePrincipalRequests: vi.fn(() => Promise.reject(new Error('db_down'))),
      deletePrincipalConsentRecords: vi.fn(() => Promise.reject(new Error('consent_down'))),
      recordConsentEvidence: vi.fn((input: (typeof evidencePayloads)[number]) => {
        evidencePayloads.push(input);
        return Promise.resolve();
      }),
    };

    const failRun = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: flakyRepo,
      cacheInvalidator: {
        invalidateByPrincipalRef: () => Promise.reject(new Error('cache_down')),
      },
    });
    expect(progressStatuses).toEqual(['running', 'partial']);
    expect(failRun.job.status).toBe('partial');
    expect(failRun.job.lastErrorCode).toBe('anonymize_requests_failed');
    expect(failRun.job.stepResults['anonymize_processing_requests']?.status).toBe('failed');
    expect(failRun.job.stepResults['anonymize_processing_requests']?.detail).toContain('anonymize');
    expect(failRun.job.stepResults['delete_token_mappings']?.status).toBe('skipped_not_applicable');
    expect(failRun.job.stepResults['delete_token_mappings']?.detail).toContain('Vault');
    expect(failRun.job.stepResults['expire_caches']?.status).toBe('failed');
    expect(failRun.job.stepResults['expire_caches']?.detail).toContain('Cache invalidation');
    expect(failRun.job.stepResults['delete_consent_records']?.status).toBe('failed');
    expect(failRun.job.stepResults['delete_consent_records']?.detail).toContain('consent_records');

    // Separate jobs isolating cache_invalidation_failed and consent_delete_failed error codes.
    const cacheJob = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-cache-err',
      idempotencyKey: 'cache-err-1',
      dataPrincipalRef: PRINCIPAL_HASH,
      reasonCode: 'data_principal_erasure',
      maxAttempts: 3,
    });
    if (!cacheJob.created) return;
    const cacheFail = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: cacheJob.job.id,
      deletionRepository: repo,
      cacheInvalidator: {
        invalidateByPrincipalRef: () => Promise.reject(new Error('cache_down')),
      },
    });
    expect(cacheFail.job.lastErrorCode).toBe('cache_invalidation_failed');

    const consentJob = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_A,
      correlationId: 'corr-consent-err',
      idempotencyKey: 'consent-err-1',
      dataPrincipalRef: PRINCIPAL_HASH,
      reasonCode: 'data_principal_erasure',
      maxAttempts: 3,
    });
    if (!consentJob.created) return;
    const consentFail = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: consentJob.job.id,
      deletionRepository: {
        ...repo,
        deletePrincipalConsentRecords: () => Promise.reject(new Error('consent_down')),
      },
    });
    expect(consentFail.job.lastErrorCode).toBe('consent_delete_failed');

    // Retry with working repo + cache invalidator + consent evidence hook completes cleanly.
    const okRepo = {
      ...repo,
      recordConsentEvidence: vi.fn((input: (typeof evidencePayloads)[number]) => {
        evidencePayloads.push(input);
        return Promise.resolve();
      }),
    };
    const okRun = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: okRepo,
      cacheInvalidator: {
        invalidateByPrincipalRef: () => Promise.resolve(3),
      },
    });
    expect(okRun.job.status).toBe('completed');
    expect(okRun.job.completedAt).not.toBeNull();
    expect(okRun.job.stepResults['expire_caches']?.affectedCount).toBe(3);
    expect(okRun.job.stepResults['expire_caches']?.detail).toContain('Invalidated 3');
    expect(evidencePayloads).toEqual([
      {
        tenantId: TENANT_A,
        dataPrincipalRef: PRINCIPAL_HASH,
        purpose: 'all_registered_purposes',
        eventType: 'erased',
        sourceRef: `deletion_job:${created.job.id}`,
      },
    ]);

    // Fails closed if final updateJobProgress returns null.
    await expect(
      executeDeletionSaga({
        tenantId: TENANT_A,
        jobId: cacheJob.job.id,
        deletionRepository: {
          ...repo,
          updateJobProgress: () => Promise.resolve(null),
        },
      }),
    ).rejects.toThrow(new RegExp(`Failed to persist deletion job status for ${cacheJob.job.id}`));
  });
});
