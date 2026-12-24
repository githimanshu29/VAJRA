import type { DeletionRepository } from '@vajra/database';
import type { LedgerRepository } from '@vajra/ledger';
import type { DeletionJobRecord, DeletionStepResult } from '@vajra/shared-types';

export const PROVIDER_DELETION_DISCLOSURE =
  'External LLM provider-side deletion is NOT claimed or verified unless explicitly supported by the vendor API.';

export interface TokenMappingDeleter {
  deleteByPrincipalRef(tenantId: string, dataPrincipalRef: string): Promise<number>;
}

export interface CacheInvalidator {
  invalidateByPrincipalRef(tenantId: string, dataPrincipalRef: string): Promise<number>;
}

export interface ExecuteDeletionSagaInput {
  readonly tenantId: string;
  readonly jobId: string;
  readonly deletionRepository: DeletionRepository;
  readonly ledgerRepository?: LedgerRepository | undefined;
  readonly tokenMappingDeleter?: TokenMappingDeleter | undefined;
  readonly cacheInvalidator?: CacheInvalidator | undefined;
}

export interface ExecuteDeletionSagaResult {
  readonly job: DeletionJobRecord;
  readonly replayedNoOp: boolean;
}

function stepResult(
  status: DeletionStepResult['status'],
  affectedCount: number,
  detail: string,
): DeletionStepResult {
  return {
    status,
    affectedCount,
    detail,
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Idempotent 11-step DPDP-aligned deletion saga (spec §12.2).
 * - Safe to replay: completed jobs return immediately with zero duplicate side effects.
 * - Completed individual steps are skipped on retry so partial failures resume cleanly.
 * - Never falsely claims external LLM provider-side deletion (`providerDeletionClaimed: false`).
 * - Transitions to `dead_letter` once `attempts >= maxAttempts`.
 */
export async function executeDeletionSaga(
  input: ExecuteDeletionSagaInput,
): Promise<ExecuteDeletionSagaResult> {
  const job = await input.deletionRepository.getDeletionJobById(input.tenantId, input.jobId);
  if (job === null) {
    throw new Error(`Deletion job not found for tenant: ${input.jobId}`);
  }
  if (job.status === 'completed') {
    return { job, replayedNoOp: true };
  }

  const attempts = job.attempts + 1;
  const steps: Record<string, DeletionStepResult> = { ...job.stepResults };
  let failedStepCode: string | null = null;

  await input.deletionRepository.updateJobProgress({
    tenantId: input.tenantId,
    jobId: job.id,
    status: 'running',
    attempts,
    stepResults: steps,
    lastErrorCode: null,
    completedAt: null,
  });

  // Step 1: Validate authority & HMAC pseudonym format (already checked at API ingress).
  steps['validate_authority'] = stepResult(
    'completed',
    1,
    'Tenant-scoped pseudonymized erasure request validated.',
  );

  // Step 2: Anonymize processing_requests.data_principal_ref (preserves immutable audit/decision FK integrity).
  if (steps['anonymize_processing_requests']?.status !== 'completed') {
    try {
      const count = await input.deletionRepository.anonymizePrincipalRequests(
        input.tenantId,
        job.dataPrincipalRef,
      );
      steps['anonymize_processing_requests'] = stepResult(
        'completed',
        count,
        `Cleared data_principal_ref on ${String(count)} processing_requests rows.`,
      );
    } catch {
      failedStepCode = 'anonymize_requests_failed';
      steps['anonymize_processing_requests'] = stepResult(
        'failed',
        0,
        'Failed to anonymize processing_requests rows.',
      );
    }
  }

  // Step 3: Vector/Lexicon policy chunks (raw customer messages are never embedded by default).
  if (steps['vector_embeddings'] === undefined) {
    steps['vector_embeddings'] = stepResult(
      'skipped_not_applicable',
      0,
      'Raw customer messages are not embedded in Lexicon policy index by default.',
    );
  }

  // Step 4: Delete encrypted Vault token mappings if configured.
  if (steps['delete_token_mappings']?.status !== 'completed') {
    if (input.tokenMappingDeleter === undefined) {
      steps['delete_token_mappings'] = stepResult(
        'skipped_not_applicable',
        0,
        'No persistent Vault token mapping store configured.',
      );
    } else {
      try {
        const deleted = await input.tokenMappingDeleter.deleteByPrincipalRef(
          input.tenantId,
          job.dataPrincipalRef,
        );
        steps['delete_token_mappings'] = stepResult(
          'completed',
          deleted,
          `Deleted ${String(deleted)} encrypted token mappings.`,
        );
      } catch {
        failedStepCode = failedStepCode ?? 'token_mapping_delete_failed';
        steps['delete_token_mappings'] = stepResult(
          'failed',
          0,
          'Failed to delete encrypted token mappings; retry scheduled.',
        );
      }
    }
  }

  // Step 5: Expire permitted caches.
  if (steps['expire_caches']?.status !== 'completed') {
    if (input.cacheInvalidator === undefined) {
      steps['expire_caches'] = stepResult(
        'skipped_not_applicable',
        0,
        'No external principal cache invalidator configured.',
      );
    } else {
      try {
        const evicted = await input.cacheInvalidator.invalidateByPrincipalRef(
          input.tenantId,
          job.dataPrincipalRef,
        );
        steps['expire_caches'] = stepResult(
          'completed',
          evicted,
          `Invalidated ${String(evicted)} cached entries.`,
        );
      } catch {
        failedStepCode = failedStepCode ?? 'cache_invalidation_failed';
        steps['expire_caches'] = stepResult(
          'failed',
          0,
          'Cache invalidation failed; retry scheduled.',
        );
      }
    }
  }

  // Step 6: Delete tenant-scoped consent_records matching subject_ref, while preserving
  // minimal append-only withdrawal/erasure proof (no raw PII or raw consent text).
  if (steps['delete_consent_records']?.status !== 'completed') {
    try {
      const deleted = await input.deletionRepository.deletePrincipalConsentRecords(
        input.tenantId,
        job.dataPrincipalRef,
      );
      if (input.deletionRepository.recordConsentEvidence !== undefined) {
        await input.deletionRepository.recordConsentEvidence({
          tenantId: input.tenantId,
          dataPrincipalRef: job.dataPrincipalRef,
          purpose: 'all_registered_purposes',
          eventType: 'erased',
          sourceRef: `deletion_job:${job.id}`,
        });
      }
      steps['delete_consent_records'] = stepResult(
        'completed',
        deleted,
        `Deleted ${String(deleted)} consent_records rows and appended minimal erasure evidence.`,
      );
    } catch {
      failedStepCode = failedStepCode ?? 'consent_delete_failed';
      steps['delete_consent_records'] = stepResult(
        'failed',
        0,
        'Failed to delete consent_records rows.',
      );
    }
  }

  // Step 7: Honest provider-side disclosure (NEVER claim unverified vendor erasure).
  steps['provider_side_erasure'] = stepResult(
    'not_supported_by_provider',
    0,
    PROVIDER_DELETION_DISCLOSURE,
  );

  // Step 8: Record privacy-safe tamper-evident Ledger evidence BEFORE marking job 'completed',
  // so a transient Ledger failure leaves the job 'partial' and retryable without losing audit proof.
  const provisionalStatus =
    failedStepCode === null
      ? 'completed'
      : attempts >= job.maxAttempts
        ? 'dead_letter'
        : Object.values(steps).some((s) => s.status === 'completed')
          ? 'partial'
          : 'failed';

  if (input.ledgerRepository !== undefined) {
    try {
      await input.ledgerRepository.appendEvent({
        tenantId: input.tenantId,
        requestId: null,
        correlationId: job.correlationId,
        traceId: job.traceId,
        eventType: `deletion.${provisionalStatus}`,
        outcome: provisionalStatus,
        actorType: 'worker',
        metadata: {
          deletionJobId: job.id,
          dataPrincipalRef: job.dataPrincipalRef,
          attempts,
          providerDeletionClaimed: false,
          lastErrorCode: failedStepCode,
        },
      });
      steps['record_ledger_evidence'] = stepResult(
        'completed',
        1,
        `Recorded deletion.${provisionalStatus} Ledger event.`,
      );
    } catch {
      failedStepCode = failedStepCode ?? 'ledger_append_failed';
      steps['record_ledger_evidence'] = stepResult(
        'failed',
        0,
        'Ledger append failed; job kept retryable without marking completed.',
      );
    }
  }

  const anyCompleted = Object.values(steps).some((s) => s.status === 'completed');
  const nextStatus =
    failedStepCode === null
      ? 'completed'
      : attempts >= job.maxAttempts
        ? 'dead_letter'
        : anyCompleted
          ? 'partial'
          : 'failed';

  const updated = await input.deletionRepository.updateJobProgress({
    tenantId: input.tenantId,
    jobId: job.id,
    status: nextStatus,
    attempts,
    stepResults: steps,
    lastErrorCode: failedStepCode,
    completedAt: nextStatus === 'completed' ? new Date() : null,
  });

  if (updated === null) {
    throw new Error(`Failed to persist deletion job status for ${job.id}`);
  }

  return { job: updated, replayedNoOp: false };
}
