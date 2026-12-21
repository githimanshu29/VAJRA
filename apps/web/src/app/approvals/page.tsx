'use client';

import { useMutation } from '@tanstack/react-query';
import {
  approvalDecisionResponseSchema,
  approvalPreviewResponseSchema,
  uuidParamSchema,
  type ApprovalDecisionResponse,
  type ApprovalPreviewResponse,
} from '@vajra/shared-types';
import { Check, Copy, Search } from 'lucide-react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState, type SubmitEvent } from 'react';
import { HoldConfirmButton } from '@/components/hold-confirm-button';
import { InspectorSheet } from '@/components/inspector-sheet';
import { NoticeBanner } from '@/components/notice-banner';
import { decisionTone, Stamp } from '@/components/stamp';

interface LookupError {
  readonly code: string;
  readonly message: string;
}

function ApprovalsWorkspace() {
  const searchParams = useSearchParams();
  const initialId = searchParams.get('requestId') ?? '';

  const [lookupInput, setLookupInput] = useState(initialId);
  const [recentIds, setRecentIds] = useState<ApprovalPreviewResponse[]>([]);
  const [activePreview, setActivePreview] = useState<ApprovalPreviewResponse | null>(null);
  const [ttlSeconds, setTtlSeconds] = useState<number>(900);
  const [lookupError, setLookupError] = useState<LookupError | null>(null);
  const [mintedResult, setMintedResult] = useState<ApprovalDecisionResponse | null>(null);
  const [copied, setCopied] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const previewMutation = useMutation({
    mutationFn: async (requestId: string) => {
      const res = await fetch(`/api/vajra/approvals/${encodeURIComponent(requestId)}`, {
        cache: 'no-store',
      });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { code?: string; message?: string } };
        throw new Error(`${err.error?.code ?? 'error'}::${err.error?.message ?? 'Lookup failed.'}`);
      }
      return approvalPreviewResponseSchema.parse(json);
    },
    onSuccess: (preview) => {
      setLookupError(null);
      setMintedResult(null);
      setActivePreview(preview);
      setRecentIds((prev) =>
        [preview, ...prev.filter((item) => item.requestId !== preview.requestId)].slice(0, 20),
      );
    },
    onError: (err) => {
      const parts = err instanceof Error ? err.message.split('::') : ['error', 'Lookup failed.'];
      setLookupError({ code: parts[0] ?? 'error', message: parts[1] ?? 'Lookup failed.' });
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
        const err = json as { error?: { code?: string; message?: string } };
        throw new Error(
          `${err.error?.code ?? 'error'}::${err.error?.message ?? 'Decision failed.'}`,
        );
      }
      return approvalDecisionResponseSchema.parse(json);
    },
    onSuccess: (result) => {
      setLookupError(null);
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
      const parts = err instanceof Error ? err.message.split('::') : ['error', 'Decision failed.'];
      setLookupError({ code: parts[0] ?? 'error', message: parts[1] ?? 'Decision failed.' });
    },
  });

  useEffect(() => {
    if (initialId && uuidParamSchema.safeParse(initialId).success) {
      previewMutation.mutate(initialId);
    }
    // Intentionally runs only when query param changes on load.
  }, [initialId]);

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
      setLookupError({ code: 'invalid_request_id', message: 'Enter a valid UUID requestId.' });
      return;
    }
    previewMutation.mutate(trimmed);
  };

  const handleCopyToken = async (token: string) => {
    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
      setTimeout(() => {
        setCopied(false);
      }, 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="mx-auto max-w-[1160px] space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-rule pb-4">
        <div>
          <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">Approval queue</h1>
          <p className="mt-1 max-w-[66ch] text-sm text-ink-secondary">
            Review HTTP 202 policy holds using privacy-safe metadata only and issue single-use
            Ed25519 approval tokens bound to tenant, payload digest, and policy version.
          </p>
        </div>
      </div>

      <NoticeBanner title="Raw prompt text is never stored or displayed">
        Previews return model, registered purpose, pseudonymous{' '}
        <code className="font-mono text-xs text-ink">dp_v1_...</code> reference, decision levels,
        and triggered rule IDs only. Approval tokens cannot bypass deterministic hard blocks.
      </NoticeBanner>

      <form
        onSubmit={handleLookup}
        className="flex flex-wrap items-end gap-3 border-b border-rule pb-5"
      >
        <div className="min-w-[260px] flex-1">
          <label
            htmlFor="approval-request-id"
            className="block text-xs font-medium text-ink-secondary"
          >
            Look up pending request UUID
          </label>
          <input
            id="approval-request-id"
            type="text"
            value={lookupInput}
            onChange={(e) => {
              setLookupInput(e.target.value);
            }}
            placeholder="00000000-0000-4000-8000-000000000000"
            className="mt-1.5 w-full rounded-[2px] border border-rule-strong bg-sheet px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-tertiary"
          />
        </div>
        <button
          type="submit"
          disabled={previewMutation.isPending}
          className="vajra-press inline-flex items-center gap-2 rounded-[2px] border border-cobalt bg-cobalt px-4 py-2 text-sm font-medium text-[var(--seal-cobalt-ink)] disabled:opacity-50"
        >
          <Search className="h-4 w-4" strokeWidth={1.5} />
          <span>{previewMutation.isPending ? 'Checking...' : 'Inspect hold'}</span>
        </button>
      </form>

      {lookupError ? (
        <NoticeBanner tone="ochre" title={`Request failed (${lookupError.code})`}>
          {lookupError.message}
        </NoticeBanner>
      ) : null}

      <div className="overflow-x-auto border border-rule bg-sheet">
        <table className="w-full min-w-[680px] border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-rule bg-rail text-xs font-semibold text-ink-secondary">
              <th className="px-4 py-2.5">Request ID</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Decision</th>
              <th className="px-4 py-2.5">Purpose</th>
              <th className="px-4 py-2.5">Rules</th>
              <th className="px-4 py-2.5 text-right">Created</th>
            </tr>
          </thead>
          <tbody>
            {recentIds.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-sm text-ink-secondary">
                  No holds inspected in this session yet. Paste a{' '}
                  <code className="font-mono text-xs">requestId</code> from Sentinel or trigger an
                  escalation in{' '}
                  <Link
                    href="/desk"
                    className="font-medium text-cobalt underline underline-offset-2"
                  >
                    Desk
                  </Link>
                  .
                </td>
              </tr>
            ) : (
              recentIds.map((item) => (
                <tr
                  key={item.requestId}
                  onClick={() => {
                    setMintedResult(null);
                    setActivePreview(item);
                  }}
                  className="vajra-hover-row cursor-pointer border-b border-rule last:border-b-0"
                >
                  <td className="px-4 py-3 font-mono text-xs text-ink">{item.requestId}</td>
                  <td className="px-4 py-3">
                    <Stamp tone={decisionTone(item.status)}>{item.status}</Stamp>
                  </td>
                  <td className="px-4 py-3">
                    <Stamp tone={decisionTone(item.finalDecision)}>{item.finalDecision}</Stamp>
                  </td>
                  <td className="px-4 py-3 text-ink-secondary">{item.purpose ?? 'unscoped'}</td>
                  <td className="px-4 py-3 font-mono text-xs text-ink-secondary">
                    {item.ruleIds.join(', ') || 'none'}
                  </td>
                  <td className="px-4 py-3 text-right text-xs text-ink-secondary tabular-nums">
                    {new Date(item.createdAt).toLocaleTimeString()}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <InspectorSheet
        open={activePreview !== null}
        onClose={() => {
          setActivePreview(null);
          setMintedResult(null);
        }}
        title="Approval hold inspection"
        subtitle={activePreview ? `Request ${activePreview.requestId}` : undefined}
      >
        {activePreview ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2 border-b border-rule pb-4">
              <Stamp tone={decisionTone(activePreview.baseDecision)}>
                Base: {activePreview.baseDecision}
              </Stamp>
              <span className="text-xs text-ink-tertiary">to</span>
              <Stamp tone={decisionTone(activePreview.finalDecision)}>
                {activePreview.finalDecision}
              </Stamp>
            </div>

            <dl className="divide-y divide-rule border border-rule bg-paper text-sm">
              {[
                ['Decision ID', activePreview.decisionId, true],
                ['Status', activePreview.status, false],
                ['Model', activePreview.model, true],
                ['Purpose', activePreview.purpose ?? 'none', false],
                ['Principal Ref', activePreview.dataPrincipalRef ?? 'not supplied', true],
                ['Policy Version', activePreview.policyVersion, true],
                ['Reason Code', activePreview.reasonCode, true],
              ].map(([label, val, mono]) => (
                <div
                  key={String(label)}
                  className="flex items-start justify-between gap-4 px-3.5 py-2.5"
                >
                  <dt className="shrink-0 text-xs font-medium text-ink-secondary">{label}</dt>
                  <dd
                    className={`min-w-0 break-all text-right text-xs text-ink ${mono ? 'font-mono' : ''}`}
                  >
                    {val}
                  </dd>
                </div>
              ))}
            </dl>

            <div>
              <h3 className="text-xs font-semibold text-ink-secondary">Triggered rule IDs</h3>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {activePreview.ruleIds.length > 0 ? (
                  activePreview.ruleIds.map((rule) => (
                    <Stamp key={rule} tone="ochre" mono>
                      {rule}
                    </Stamp>
                  ))
                ) : (
                  <span className="text-xs text-ink-tertiary">None reported</span>
                )}
              </div>
            </div>

            {mintedResult?.status === 'approved' ? (
              <div className="space-y-3 border border-cobalt bg-cobalt-soft/50 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-cobalt">
                    One-time Ed25519 token issued
                  </span>
                  <span className="font-mono text-xs text-ink tabular-nums">
                    TTL {String(remainingSec)}s
                  </span>
                </div>
                <p className="text-xs text-ink-secondary">
                  Token is not persisted after closing this sheet. Copy and attach it as{' '}
                  <code className="font-mono text-ink">x-vajra-approval-token</code> when
                  resubmitting the exact payload.
                </p>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 break-all border border-rule bg-sheet p-2 font-mono text-[11px] text-ink">
                    {mintedResult.approvalToken}
                  </code>
                  <button
                    type="button"
                    onClick={() => {
                      void handleCopyToken(mintedResult.approvalToken);
                    }}
                    className="vajra-press inline-flex shrink-0 items-center gap-1 rounded-[2px] border border-rule-strong bg-sheet px-2.5 py-2 text-xs font-medium text-ink"
                  >
                    {copied ? (
                      <Check className="h-3.5 w-3.5 text-malachite" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <Link
                  href="/desk"
                  className="inline-block text-xs font-semibold text-cobalt underline underline-offset-2"
                >
                  Open Desk to resubmit payload
                </Link>
              </div>
            ) : mintedResult?.status === 'rejected' ? (
              <NoticeBanner tone="oxblood" title="Hold rejected">
                Decision <code className="font-mono text-xs">{mintedResult.decisionId}</code> has
                been marked rejected with zero provider egress.
              </NoticeBanner>
            ) : (
              <div className="space-y-4 border-t border-rule pt-4">
                <div className="flex items-center justify-between gap-4">
                  <label htmlFor="approval-ttl" className="text-xs font-medium text-ink-secondary">
                    Token lifetime
                  </label>
                  <select
                    id="approval-ttl"
                    value={ttlSeconds}
                    onChange={(e) => {
                      setTtlSeconds(Number(e.target.value));
                    }}
                    className="rounded-[2px] border border-rule-strong bg-sheet px-2.5 py-1.5 text-xs text-ink"
                  >
                    <option value={300}>5 minutes (300s)</option>
                    <option value={900}>15 minutes (900s)</option>
                    <option value={1800}>30 minutes (1800s)</option>
                    <option value={3600}>60 minutes (3600s)</option>
                  </select>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    disabled={
                      decideMutation.isPending || activePreview.status !== 'pending_approval'
                    }
                    onClick={() => {
                      decideMutation.mutate({
                        requestId: activePreview.requestId,
                        decision: 'approve',
                      });
                    }}
                    className="vajra-press flex-1 rounded-[2px] border border-cobalt bg-cobalt px-4 py-2 text-sm font-semibold text-[var(--seal-cobalt-ink)] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {decideMutation.isPending ? 'Signing...' : 'Approve and mint token'}
                  </button>

                  <HoldConfirmButton
                    label="Hold to reject"
                    holdingLabel="Releasing rejects..."
                    tone="oxblood"
                    disabled={
                      decideMutation.isPending || activePreview.status !== 'pending_approval'
                    }
                    onConfirm={() => {
                      decideMutation.mutate({
                        requestId: activePreview.requestId,
                        decision: 'reject',
                      });
                    }}
                  />
                </div>
                {activePreview.status !== 'pending_approval' ? (
                  <p className="text-xs text-ink-tertiary">
                    Only requests in <code className="font-mono">pending_approval</code> status can
                    be decided.
                  </p>
                ) : null}
              </div>
            )}
          </div>
        ) : null}
      </InspectorSheet>
    </div>
  );
}

export default function ApprovalsPage() {
  return (
    <Suspense
      fallback={<div className="text-sm text-ink-secondary">Loading approval queue...</div>}
    >
      <ApprovalsWorkspace />
    </Suspense>
  );
}
