'use client';

import { useMutation, useQuery } from '@tanstack/react-query';
import {
  deletionJobRecordSchema,
  deletionRequestAcceptedResponseSchema,
  uuidParamSchema,
  type DeletionJobRecord,
} from '@vajra/shared-types';
import { useState, type SubmitEvent } from 'react';
import { Confirm, CopyAction } from '@/components/controls';
import { useRole } from '@/components/console-shell';
const INTERNAL_STEPS = [
  {
    key: 'validate_authority',
    label: '1. Validate authority',
    desc: 'Confirm tenant scope and HMAC-pseudonymized subject reference.',
  },
  {
    key: 'anonymize_processing_requests',
    label: '2. Anonymize processing requests',
    desc: 'Clear subject references while preserving immutable audit FK integrity.',
  },
  {
    key: 'vector_embeddings',
    label: '3. Purge vector embeddings',
    desc: 'Raw customer prompts are not embedded in Lexicon policy index by default.',
  },
  {
    key: 'delete_token_mappings',
    label: '4. Delete Vault token mappings',
    desc: 'Remove reversible encrypted token mappings when persistent storage exists.',
  },
  {
    key: 'expire_caches',
    label: '5. Expire caches',
    desc: 'Evict any principal-scoped transient cache entries.',
  },
  {
    key: 'delete_consent_records',
    label: '6. Delete consent records',
    desc: 'Remove active consent rows and append minimal erasure evidence.',
  },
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
      setPrincipalInput('');
      setActiveJobId(accepted.job.id);
      setLookupJobId(accepted.job.id);
      setDisclosure(accepted.disclosure);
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
    setDisclosure(null);
    setActiveJobId(trimmed);
  };

  const job = jobQuery.data;
  const canRetry =
    job && (job.status === 'partial' || job.status === 'failed' || job.status === 'dead_letter');
  const isPolling = job?.status === 'queued' || job?.status === 'running';

  const canWrite = useRole() === 'admin';
  const providerStep = job?.stepResults['provider_side_erasure'];
  return (
    <>
      <h1>Erasure</h1>
      <p>Track internal deletion work. External providers may still hold their own copies.</p>
      <div className="split">
        <div className="stack">
          <form className="sheet stack" onSubmit={handleLookup}>
            <label>
              Existing job ID
              <input
                required
                placeholder="Job UUID"
                value={lookupJobId}
                onChange={(e) => {
                  setLookupJobId(e.target.value);
                }}
              />
            </label>
            <button className="outline">Find job</button>
          </form>
          {errorMsg ? <p role="alert">{errorMsg}</p> : null}
          {canWrite ? (
            <section className="sheet stack">
              <h3>Start erasure</h3>
              <label>
                Principal identifier
                <input
                  value={principalInput}
                  autoComplete="off"
                  onChange={(e) => {
                    setPrincipalInput(e.target.value);
                  }}
                />
              </label>
              <label>
                Reason
                <select
                  value={reasonCode}
                  onChange={(e) => {
                    setReasonCode(e.target.value);
                  }}
                >
                  {[
                    'data_principal_erasure',
                    'consent_withdrawn',
                    'retention_expired',
                    'manual_compliance_request',
                  ].map((r) => (
                    <option key={r} value={r}>
                      {r.replaceAll('_', ' ')}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Idempotency key (optional)
                <input
                  value={idempotencyKey}
                  onChange={(e) => {
                    setIdempotencyKey(e.target.value);
                  }}
                />
              </label>
              <Confirm
                label="Start erasure"
                context="This queues irreversible deletion for the specified principal. Check the identifier and reason before confirming."
                disabled={!principalInput.trim() || createMutation.isPending}
                onConfirm={() => {
                  createMutation.mutate();
                }}
              />
            </section>
          ) : (
            <p>Only admins can start or retry erasure.</p>
          )}
        </div>
        <section className="sheet stack">
          <h3>{job ? job.status : 'Job progress'}</h3>
          {jobQuery.isLoading ? <p>Fetching progress…</p> : null}
          {jobQuery.isError ? <p role="alert">{jobQuery.error.message}</p> : null}
          {job ? (
            <>
              <code>{job.id}</code>
              <CopyAction value={job.id} label="Copy job ID" />
              <small>
                {job.dataPrincipalRef} · Attempt {job.attempts} of {job.maxAttempts}
              </small>
              <p>{disclosure}</p>
              {job.lastErrorCode ? <p role="alert">{job.lastErrorCode}</p> : null}
              <button className="outline" onClick={() => void jobQuery.refetch()}>
                {isPolling ? 'Updating automatically…' : 'Refresh'}
              </button>
              {canRetry && canWrite ? (
                <button
                  className="primary"
                  disabled={retryMutation.isPending}
                  onClick={() => {
                    retryMutation.mutate(job.id);
                  }}
                >
                  Retry failed steps
                </button>
              ) : null}
            </>
          ) : null}
          <ol>
            {INTERNAL_STEPS.map((s) => {
              const r = job?.stepResults[s.key];
              return (
                <li key={s.key} className="row">
                  <div>
                    <b>
                      {s.label} · {r?.status ?? (job ? 'pending' : 'waiting')}
                    </b>
                    <p>{r ? r.detail + ' · affected ' + String(r.affectedCount) : s.desc}</p>
                  </div>
                </li>
              );
            })}
          </ol>
          <b>External erasure · {providerStep?.status ?? 'not claimed'}</b>
          <p>{providerStep?.detail ?? 'VAJRA cannot verify provider-side deletion.'}</p>
        </section>
      </div>
    </>
  );
}
