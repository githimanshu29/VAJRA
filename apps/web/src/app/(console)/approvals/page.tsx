'use client';

import { useMutation } from '@tanstack/react-query';
import {
  approvalDecisionResponseSchema,
  approvalPreviewResponseSchema,
  uuidParamSchema,
  type ApprovalDecisionResponse,
  type ApprovalPreviewResponse,
} from '@vajra/shared-types';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState, type SubmitEvent } from 'react';
import { Confirm, CopyAction } from '@/components/controls';
import { useRole } from '@/components/console-shell';
function ApprovalsWorkspace() {
  const searchParams = useSearchParams();

  const initialId = searchParams.get('requestId') ?? '';

  const userRole = useRole();
  const canDecide = userRole === 'reviewer' || userRole === 'admin';

  const [lookupInput, setLookupInput] = useState(initialId);
  const [recentIds, setRecentIds] = useState<ApprovalPreviewResponse[]>([]);
  const [activePreview, setActivePreview] = useState<ApprovalPreviewResponse | null>(null);
  const [ttlSeconds, setTtlSeconds] = useState<number>(900);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [mintedResult, setMintedResult] = useState<ApprovalDecisionResponse | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const previewMutation = useMutation({
    onMutate: () => {
      setActivePreview(null);
      setMintedResult(null);
      setErrorMsg(null);
    },
    mutationFn: async (requestId: string) => {
      const res = await fetch(`/api/vajra/approvals/${encodeURIComponent(requestId)}`, {
        cache: 'no-store',
      });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Lookup failed.');
      }
      return approvalPreviewResponseSchema.parse(json);
    },
    onSuccess: (preview) => {
      setErrorMsg(null);
      setMintedResult(null);
      setActivePreview(preview);
      setRecentIds((prev) =>
        [preview, ...prev.filter((item) => item.requestId !== preview.requestId)].slice(0, 10),
      );
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Lookup failed.');
    },
  });

  const decideMutation = useMutation({
    mutationFn: async (input: { requestId: string; decision: 'approve' | 'reject' }) => {
      const res = await fetch(
        `/api/vajra/approvals/${encodeURIComponent(input.requestId)}/decide`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            decision: input.decision,
            ttlSeconds,
          }),
        },
      );
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Decision failed.');
      }
      return approvalDecisionResponseSchema.parse(json);
    },
    onSuccess: (result) => {
      setErrorMsg(null);
      setNowMs(Date.now());
      setMintedResult(result);
      setRecentIds((prev) =>
        prev.map((item) =>
          item.requestId === result.requestId
            ? { ...item, status: result.status === 'rejected' ? 'blocked' : 'pending_approval' }
            : item,
        ),
      );
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Decision failed.');
    },
  });

  const { mutate: inspectById } = previewMutation;
  useEffect(() => {
    if (canDecide && initialId && uuidParamSchema.safeParse(initialId).success) {
      inspectById(initialId);
    }
  }, [initialId, inspectById, canDecide]);

  const approvedExpiry =
    mintedResult && mintedResult.status === 'approved' ? Date.parse(mintedResult.expiresAt) : null;

  useEffect(() => {
    if (!approvedExpiry) return;
    const id = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      clearInterval(id);
    };
  }, [approvedExpiry]);

  const remainingSec = approvedExpiry ? Math.max(0, Math.ceil((approvedExpiry - nowMs) / 1000)) : 0;

  const handleLookup = (e: SubmitEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmed = lookupInput.trim();
    if (!uuidParamSchema.safeParse(trimmed).success) {
      setErrorMsg('Enter a valid UUID requestId.');
      return;
    }
    inspectById(trimmed);
  };

  const isPending = activePreview?.status === 'pending_approval';

  const busy = previewMutation.isPending || decideMutation.isPending;
  return (
    <>
      <h1>Approvals</h1>
      {!canDecide ? (
        <p>Only reviewers and admins can access held requests.</p>
      ) : (
        <>
          <p>Find a request by its ID. Only the decision details are available for review.</p>
          <form className="lookup" onSubmit={handleLookup}>
            <label>
              Request ID
              <input
                required
                placeholder="Request UUID"
                value={lookupInput}
                disabled={busy}
                onChange={(e) => {
                  setLookupInput(e.target.value);
                  setActivePreview(null);
                  setMintedResult(null);
                }}
              />
            </label>
            <button className="primary" disabled={busy}>
              Look up
            </button>
          </form>
          {errorMsg ? <p role="alert">{errorMsg}</p> : null}
          {recentIds.length ? (
            <details>
              <summary>Recent lookups ({recentIds.length})</summary>
              {recentIds.map((r) => (
                <button
                  key={r.requestId}
                  disabled={busy}
                  className="row"
                  onClick={() => {
                    setLookupInput(r.requestId);
                    inspectById(r.requestId);
                  }}
                >
                  {r.requestId} · {r.status}
                </button>
              ))}
            </details>
          ) : null}
          {previewMutation.isPending ? <p>Looking up request…</p> : null}
          {activePreview ? (
            <div className="split">
              <section className="sheet">
                <h3>{(mintedResult?.status ?? activePreview.status).replaceAll('_', ' ')}</h3>
                <dl>
                  {Object.entries({
                    'Request ID': activePreview.requestId,
                    'Decision ID': activePreview.decisionId,
                    'Initial decision': activePreview.baseDecision,
                    'Final decision': activePreview.finalDecision,
                    Rules: activePreview.ruleIds.join(', '),
                    Reason: activePreview.reasonCode,
                    Model: activePreview.model,
                    Purpose: activePreview.purpose,
                    Policy: activePreview.policyVersion,
                    Principal: activePreview.dataPrincipalRef,
                  }).map(([k, v]) => (
                    <div className="row" key={k}>
                      <dt>{k}</dt>
                      <dd>
                        <code>{v || '—'}</code>
                      </dd>
                      {k.endsWith(' ID') && v ? <CopyAction value={v} /> : null}
                    </div>
                  ))}
                </dl>
              </section>
              <section className="sheet stack">
                {mintedResult?.status === 'approved' ? (
                  <>
                    <h3>{remainingSec ? 'Single-use token ready' : 'Token expired'}</h3>
                    {remainingSec ? (
                      <>
                        <p>
                          {remainingSec}s remaining. Use the same prompt and policy on the request
                          desk.
                        </p>
                        <CopyAction
                          label="Copy one-time token"
                          value={mintedResult.approvalToken}
                        />
                      </>
                    ) : null}
                    <Link className="primary" href="/desk">
                      Return to request desk
                    </Link>
                  </>
                ) : mintedResult?.status === 'rejected' ? (
                  <p>Request rejected. Decision {mintedResult.decisionId}</p>
                ) : isPending ? (
                  <>
                    <h3>Review decision</h3>
                    <label>
                      Token lifetime
                      <select
                        value={ttlSeconds}
                        disabled={busy}
                        onChange={(e) => {
                          setTtlSeconds(Number(e.target.value));
                        }}
                      >
                        {[5, 15, 30, 60].map((n) => (
                          <option key={n} value={n * 60}>
                            {n} minutes
                          </option>
                        ))}
                      </select>
                    </label>
                    <button
                      disabled={busy}
                      className="primary"
                      onClick={() => {
                        decideMutation.mutate({
                          requestId: activePreview.requestId,
                          decision: 'approve',
                        });
                      }}
                    >
                      Approve and issue token
                    </button>
                    <Confirm
                      disabled={busy}
                      label="Reject request"
                      context={
                        'Permanently reject ' +
                        activePreview.requestId +
                        '? This action cannot be undone.'
                      }
                      onConfirm={() => {
                        decideMutation.mutate({
                          requestId: activePreview.requestId,
                          decision: 'reject',
                        });
                      }}
                    />
                  </>
                ) : (
                  <p>This request is no longer pending.</p>
                )}
              </section>
            </div>
          ) : null}
        </>
      )}
    </>
  );
}
export default function ApprovalsPage() {
  return (
    <Suspense fallback={<p>Loading approvals…</p>}>
      <ApprovalsWorkspace />
    </Suspense>
  );
}
