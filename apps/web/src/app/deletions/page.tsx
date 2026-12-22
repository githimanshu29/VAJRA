'use client';

import { useMutation, useQuery } from '@tanstack/react-query';
import {
  deletionJobRecordSchema,
  deletionRequestAcceptedResponseSchema,
  uuidParamSchema,
  type DeletionJobRecord,
} from '@vajra/shared-types';
import { RefreshCw, RotateCcw, Search } from 'lucide-react';
import { useState, type SubmitEvent } from 'react';
import { HoldConfirmButton } from '@/components/hold-confirm-button';
import { NoticeBanner } from '@/components/notice-banner';
import { deletionStatusTone, Stamp } from '@/components/stamp';

const DELETION_STEPS = [
  { key: 'validate_authority', label: 'Validate authority' },
  { key: 'anonymize_processing_requests', label: 'Anonymize processing requests' },
  { key: 'vector_embeddings', label: 'Purge vector embeddings' },
  { key: 'delete_token_mappings', label: 'Delete Vault token mappings' },
  { key: 'expire_caches', label: 'Expire caches' },
  { key: 'delete_consent_records', label: 'Delete consent records' },
  { key: 'provider_side_erasure', label: 'External provider-side erasure' },
] as const;

export default function DeletionsPage() {
  const [principalInput, setPrincipalInput] = useState('');
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [reasonCode, setReasonCode] = useState('data_principal_erasure');
  const [lookupJobId, setLookupJobId] = useState('');
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [disclosure, setDisclosure] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const jobQuery = useQuery<DeletionJobRecord>({
    queryKey: ['vajra-deletion-job', activeJobId],
    queryFn: async () => {
      const res = await fetch(`/api/vajra/deletions/${encodeURIComponent(activeJobId ?? '')}`, {
        cache: 'no-store',
      });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Failed to fetch deletion job.');
      }
      return deletionJobRecordSchema.parse(json);
    },
    enabled: activeJobId !== null,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'queued' || status === 'running' ? 2500 : false;
    },
    retry: false,
  });

  const createMutation = useMutation({
    mutationFn: async () => {
      const trimmedRef = principalInput.trim();
      if (trimmedRef.length === 0) {
        throw new Error('Enter a data principal identifier to hash server-side.');
      }
      const res = await fetch('/api/vajra/deletions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          dataPrincipalRef: trimmedRef,
          reasonCode,
          ...(idempotencyKey.trim().length > 0 ? { idempotencyKey: idempotencyKey.trim() } : {}),
        }),
      });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Failed to queue deletion job.');
      }
      return deletionRequestAcceptedResponseSchema.parse(json);
    },
    onSuccess: (accepted) => {
      setErrorMsg(null);
      setActiveJobId(accepted.job.id);
      setLookupJobId(accepted.job.id);
      setDisclosure(accepted.disclosure);
      // Clear raw input immediately so identifiers do not linger on screen.
      setPrincipalInput('');
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to queue erasure request.');
    },
  });

  const retryMutation = useMutation({
    mutationFn: async (jobId: string) => {
      const res = await fetch(`/api/vajra/deletions/${encodeURIComponent(jobId)}/retry`, {
        method: 'POST',
      });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Retry failed.');
      }
      return deletionJobRecordSchema.parse(json);
    },
    onSuccess: () => {
      setErrorMsg(null);
      void jobQuery.refetch();
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Retry failed.');
    },
  });

  const handleLookup = (e: SubmitEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmed = lookupJobId.trim();
    if (!uuidParamSchema.safeParse(trimmed).success) {
      setErrorMsg('Enter a valid UUID deletion job ID.');
      return;
    }
    setErrorMsg(null);
    setActiveJobId(trimmed);
  };

  const job = jobQuery.data;
  const canRetry =
    job && (job.status === 'partial' || job.status === 'failed' || job.status === 'dead_letter');

  return (
    <div className="mx-auto max-w-[1160px] space-y-6">
      <div className="border-b border-rule pb-4">
        <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">
          Data-principal erasure
        </h1>
        <p className="mt-1 max-w-[68ch] text-sm text-ink-secondary">
          Queue durable DPDP erasure sagas via the transactional outbox and{' '}
          <code className="font-mono text-xs text-ink">pg-boss</code> worker queue. Raw identifiers
          are HMAC-SHA256 pseudonymized server-side before storage.
        </p>
      </div>

      <div className="grid gap-8 lg:grid-cols-[minmax(0,440px)_minmax(0,1fr)]">
        {/* Queue erasure form */}
        <section className="space-y-4">
          <h2 className="text-sm font-semibold text-ink">Queue a new erasure job</h2>

          <div className="space-y-4 border border-rule bg-sheet p-5">
            <div>
              <label
                htmlFor="principal-ref"
                className="block text-xs font-medium text-ink-secondary"
              >
                Data principal identifier
              </label>
              <input
                id="principal-ref"
                type="text"
                autoComplete="off"
                value={principalInput}
                onChange={(e) => {
                  setPrincipalInput(e.target.value);
                }}
                placeholder="customer-id-or-account-key"
                className="mt-1.5 w-full rounded-[2px] border border-rule-strong bg-paper px-3 py-2 text-sm text-ink placeholder:text-ink-tertiary"
              />
              <p className="mt-1 text-xs text-ink-tertiary">
                Hashed on Sentinel with <code className="font-mono">PRINCIPAL_REF_SECRET</code> to{' '}
                <code className="font-mono">dp_v1_&lt;64hex&gt;</code>; cleared after submit.
              </p>
            </div>

            <div>
              <label
                htmlFor="erasure-idemp"
                className="block text-xs font-medium text-ink-secondary"
              >
                Idempotency key (optional)
              </label>
              <input
                id="erasure-idemp"
                type="text"
                value={idempotencyKey}
                onChange={(e) => {
                  setIdempotencyKey(e.target.value);
                }}
                placeholder="del_ticket_2026_001"
                className="mt-1.5 w-full rounded-[2px] border border-rule-strong bg-paper px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-tertiary"
              />
            </div>

            <div>
              <label
                htmlFor="erasure-reason"
                className="block text-xs font-medium text-ink-secondary"
              >
                Reason code
              </label>
              <select
                id="erasure-reason"
                value={reasonCode}
                onChange={(e) => {
                  setReasonCode(e.target.value);
                }}
                className="mt-1.5 w-full rounded-[2px] border border-rule-strong bg-paper px-3 py-2 text-sm text-ink"
              >
                <option value="data_principal_erasure">data_principal_erasure</option>
                <option value="consent_withdrawn">consent_withdrawn</option>
                <option value="retention_expired">retention_expired</option>
                <option value="manual_compliance_request">manual_compliance_request</option>
              </select>
            </div>

            <NoticeBanner tone="ochre" title="External provider deletion is not claimed">
              <span className="text-xs">
                Sentinel enforces{' '}
                <code className="font-mono text-ink">providerDeletionClaimed: false</code> at the
                PostgreSQL CHECK constraint level. Third-party LLM vendors are not claimed purged.
              </span>
            </NoticeBanner>

            <HoldConfirmButton
              label="Queue erasure job"
              holdingLabel="Keep holding to queue..."
              tone="oxblood"
              className="w-full"
              disabled={createMutation.isPending || principalInput.trim().length === 0}
              onConfirm={() => {
                createMutation.mutate();
              }}
            />
          </div>

          <form onSubmit={handleLookup} className="space-y-2 border-t border-rule pt-4">
            <label htmlFor="lookup-job-id" className="block text-xs font-medium text-ink-secondary">
              Track existing deletion job UUID
            </label>
            <div className="flex gap-2">
              <input
                id="lookup-job-id"
                type="text"
                value={lookupJobId}
                onChange={(e) => {
                  setLookupJobId(e.target.value);
                }}
                placeholder="00000000-0000-4000-8000-000000000000"
                className="min-w-0 flex-1 rounded-[2px] border border-rule-strong bg-sheet px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-tertiary"
              />
              <button
                type="submit"
                className="vajra-press inline-flex items-center gap-1.5 rounded-[2px] border border-rule-strong bg-sheet px-3 py-2 text-xs font-medium text-ink"
              >
                <Search className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>Load</span>
              </button>
            </div>
          </form>

          {errorMsg ? (
            <NoticeBanner tone="oxblood" title="Erasure operation error">
              {errorMsg}
            </NoticeBanner>
          ) : null}
        </section>

        {/* Sequential saga step tracker */}
        <section className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <h2 className="text-sm font-semibold text-ink">Saga execution tracker</h2>
            {activeJobId ? (
              <div className="flex items-center gap-2">
                {canRetry ? (
                  <button
                    type="button"
                    disabled={retryMutation.isPending}
                    onClick={() => {
                      retryMutation.mutate(activeJobId);
                    }}
                    className="vajra-press inline-flex items-center gap-1.5 rounded-[2px] border border-ochre bg-ochre-soft px-3 py-1 text-xs font-semibold text-ochre"
                  >
                    <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.5} />
                    <span>Retry job</span>
                  </button>
                ) : null}
                <button
                  type="button"
                  onClick={() => {
                    void jobQuery.refetch();
                  }}
                  className="vajra-press inline-flex items-center gap-1.5 rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-xs text-ink-secondary hover:text-ink"
                >
                  <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
                  <span>Poll</span>
                </button>
              </div>
            ) : null}
          </div>

          {!job ? (
            <div className="border border-rule bg-sheet px-6 py-12 text-center text-sm text-ink-secondary">
              {jobQuery.isLoading
                ? 'Fetching deletion job state...'
                : jobQuery.isError
                  ? jobQuery.error instanceof Error
                    ? jobQuery.error.message
                    : 'Deletion job unavailable.'
                  : 'Queue an erasure job or paste a job UUID to track all 7 saga stages.'}
            </div>
          ) : (
            <div className="space-y-4 border border-rule bg-sheet p-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-rule pb-4">
                <div>
                  <div className="font-mono text-xs text-ink-secondary">{job.id}</div>
                  <div className="mt-1 font-mono text-[11px] text-ink-tertiary">
                    {job.dataPrincipalRef}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Stamp tone={deletionStatusTone(job.status)}>{job.status}</Stamp>
                  <Stamp tone="neutral" mono>
                    attempts {String(job.attempts)}/{String(job.maxAttempts)}
                  </Stamp>
                </div>
              </div>

              {disclosure ? <p className="text-xs text-ink-secondary">{disclosure}</p> : null}

              {/* Genuinely sequential saga stages */}
              <ol className="divide-y divide-rule border border-rule bg-paper">
                {DELETION_STEPS.map((step, idx) => {
                  const res = job.stepResults[step.key];
                  const isProviderNA = step.key === 'provider_side_erasure';
                  const statusText =
                    res?.status ?? (isProviderNA ? 'not_supported_by_provider' : 'pending');
                  const tone =
                    statusText === 'completed'
                      ? 'malachite'
                      : statusText === 'failed'
                        ? 'oxblood'
                        : statusText === 'not_supported_by_provider'
                          ? 'ochre'
                          : 'neutral';
                  return (
                    <li
                      key={step.key}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                    >
                      <div className="flex items-center gap-3">
                        <span className="w-5 font-mono text-xs text-ink-tertiary tabular-nums">
                          {String(idx + 1)}.
                        </span>
                        <div>
                          <div className="font-medium text-ink">{step.label}</div>
                          <div className="text-xs text-ink-secondary">
                            {res
                              ? `${res.detail} (affected: ${String(res.affectedCount)})`
                              : isProviderNA
                                ? 'providerDeletionClaimed: false (external LLM APIs lack deletion guarantees)'
                                : 'Awaiting worker claim'}
                          </div>
                        </div>
                      </div>
                      <Stamp tone={tone} mono>
                        {statusText}
                      </Stamp>
                    </li>
                  );
                })}
              </ol>

              {job.lastErrorCode ? (
                <NoticeBanner tone="oxblood" title="Last worker error code">
                  <code className="font-mono text-xs">{job.lastErrorCode}</code>
                </NoticeBanner>
              ) : null}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
