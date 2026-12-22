'use client';

import { useGSAP } from '@gsap/react';
import { useMutation, useQuery } from '@tanstack/react-query';
import {
  ledgerVerifyResponseSchema,
  paginatedAuditEventsResponseSchema,
  paginatedLedgerEventsResponseSchema,
  type AuditEventRecord,
  type LedgerEventRecord,
  type LedgerVerifyResponse,
  type PaginatedAuditEventsResponse,
  type PaginatedLedgerEventsResponse,
} from '@vajra/shared-types';
import gsap from 'gsap';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { useRef, useState } from 'react';
import { InspectorSheet } from '@/components/inspector-sheet';
import { NoticeBanner } from '@/components/notice-banner';
import { Stamp } from '@/components/stamp';
import type { MetricsPayload } from '@/lib/ui-types';

gsap.registerPlugin(useGSAP);

function shortHash(value: string): string {
  return `${value.slice(0, 10)}...${value.slice(-6)}`;
}

export default function LedgerPage() {
  const [activeTab, setActiveTab] = useState<'ledger' | 'audit'>('ledger');
  const [afterSeq, setAfterSeq] = useState<number | undefined>(undefined);
  const [auditCursor, setAuditCursor] = useState<string | undefined>(undefined);
  const [selectedLedgerEvent, setSelectedLedgerEvent] = useState<LedgerEventRecord | null>(null);
  const [selectedAuditEvent, setSelectedAuditEvent] = useState<AuditEventRecord | null>(null);
  const [verifyResult, setVerifyResult] = useState<LedgerVerifyResponse | null>(null);
  const [sweepKey, setSweepKey] = useState(0);

  const spineRef = useRef<HTMLDivElement | null>(null);

  const ledgerQuery = useQuery<PaginatedLedgerEventsResponse>({
    queryKey: ['vajra-ledger-events', afterSeq ?? 0],
    queryFn: async () => {
      const qs = new URLSearchParams({ limit: '25' });
      if (afterSeq !== undefined) qs.set('afterSeq', String(afterSeq));
      const res = await fetch(`/api/vajra/ledger/events?${qs.toString()}`, { cache: 'no-store' });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as {
          error?: { message?: string };
        } | null;
        throw new Error(body?.error?.message ?? 'Failed to load ledger events.');
      }
      return paginatedLedgerEventsResponseSchema.parse(await res.json());
    },
    retry: false,
  });

  const auditQuery = useQuery<PaginatedAuditEventsResponse>({
    queryKey: ['vajra-audit-events', auditCursor ?? ''],
    queryFn: async () => {
      const qs = new URLSearchParams({ limit: '25' });
      if (auditCursor !== undefined) qs.set('cursor', auditCursor);
      const res = await fetch(`/api/vajra/audit-events?${qs.toString()}`, { cache: 'no-store' });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as {
          error?: { message?: string };
        } | null;
        throw new Error(body?.error?.message ?? 'Failed to load audit events.');
      }
      return paginatedAuditEventsResponseSchema.parse(await res.json());
    },
    enabled: activeTab === 'audit',
    retry: false,
  });

  const metricsQuery = useQuery<MetricsPayload>({
    queryKey: ['vajra-metrics'],
    queryFn: async () => {
      const res = await fetch('/api/vajra/metrics', { cache: 'no-store' });
      if (!res.ok) throw new Error('Metrics unavailable');
      return (await res.json()) as MetricsPayload;
    },
    refetchInterval: 15_000,
    retry: false,
  });

  const verifyMutation = useMutation({
    mutationFn: async () => {
      const res = await fetch('/api/vajra/ledger/verify', { cache: 'no-store' });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Verification failed.');
      }
      return ledgerVerifyResponseSchema.parse(json);
    },
    onSuccess: (result) => {
      setVerifyResult(result);
      setSweepKey((k) => k + 1);
    },
  });

  // Signature GSAP Moment #2: Hairline chain verification sweep along the ledger spine.
  useGSAP(
    () => {
      if (sweepKey === 0 || !spineRef.current) return;
      const mm = gsap.matchMedia();
      mm.add('(prefers-reduced-motion: no-preference)', () => {
        const bar = spineRef.current?.querySelector('.ledger-verify-beam');
        const tbody = spineRef.current?.querySelector('tbody');
        if (!bar || !tbody) return;
        const tbodyHeight = tbody.getBoundingClientRect().height;
        gsap.fromTo(
          bar,
          { y: 0, autoAlpha: 1 },
          {
            y: Math.max(24, tbodyHeight - 2),
            duration: 0.72,
            ease: 'power2.out',
            onComplete: () => {
              gsap.to(bar, { autoAlpha: 0, duration: 0.25 });
            },
          },
        );
      });
      return () => {
        mm.revert();
      };
    },
    { scope: spineRef, dependencies: [sweepKey] },
  );

  const spineColor =
    verifyResult === null ? 'bg-rule-strong' : verifyResult.intact ? 'bg-malachite' : 'bg-oxblood';

  const events = ledgerQuery.data?.items ?? [];
  const violatedSeq = verifyResult?.firstViolation?.seqNum ?? null;
  const m = metricsQuery.data?.metrics;

  return (
    <div className="mx-auto max-w-[1200px] space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-rule pb-4">
        <div>
          <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">
            Cryptographic ledger
          </h1>
          <p className="mt-1 max-w-[66ch] text-sm text-ink-secondary">
            Append-only SHA-256 hash chain with periodic Merkle roots. Tamper-evident (not
            tamper-proof): detects silent edits, sequence gaps, or anchor mismatches.
          </p>
        </div>
        <button
          type="button"
          disabled={verifyMutation.isPending}
          onClick={() => {
            verifyMutation.mutate();
          }}
          className="vajra-press inline-flex items-center gap-2 rounded-[2px] border border-cobalt bg-cobalt px-4 py-2 text-sm font-semibold text-[var(--seal-cobalt-ink)] disabled:opacity-50"
        >
          <ShieldCheck className="h-4 w-4" strokeWidth={1.5} />
          <span>{verifyMutation.isPending ? 'Verifying...' : 'Verify chain'}</span>
        </button>
      </div>

      {/* Status ribbon */}
      <div className="grid grid-cols-2 border border-rule bg-sheet sm:grid-cols-4">
        <div className="border-b border-r border-rule px-4 py-3 sm:border-b-0">
          <div className="text-xs text-ink-secondary">Chain status</div>
          <div className="mt-1.5">
            {verifyResult ? (
              <Stamp tone={verifyResult.intact ? 'malachite' : 'oxblood'}>
                {verifyResult.status.toUpperCase()}
              </Stamp>
            ) : (
              <Stamp tone="neutral">UNVERIFIED</Stamp>
            )}
          </div>
        </div>
        <div className="border-b border-rule px-4 py-3 sm:border-b-0 sm:border-r">
          <div className="text-xs text-ink-secondary">Verified events</div>
          <div className="mt-1 text-lg font-semibold text-ink tabular-nums">
            {verifyResult ? String(verifyResult.verifiedEventCount) : '—'}
          </div>
        </div>
        <div className="border-r border-rule px-4 py-3">
          <div className="text-xs text-ink-secondary">Anchored Merkle batches</div>
          <div className="mt-1 text-lg font-semibold text-ink tabular-nums">
            {verifyResult ? String(verifyResult.verifiedAnchorCount) : '—'}
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-xs text-ink-secondary">Integrity model</div>
          <div className="mt-1 font-mono text-xs font-medium text-ink">tamper_evident</div>
        </div>
      </div>

      {verifyMutation.isError ? (
        <NoticeBanner tone="ochre" title="Verification unavailable">
          {verifyMutation.error instanceof Error
            ? verifyMutation.error.message
            : 'Unable to reach Sentinel.'}
        </NoticeBanner>
      ) : null}

      {verifyResult && !verifyResult.intact && verifyResult.firstViolation ? (
        <NoticeBanner
          tone="oxblood"
          title={`Violation detected: ${verifyResult.firstViolation.code}`}
        >
          <p>
            Sequence{' '}
            <code className="font-mono text-xs text-ink">
              {verifyResult.firstViolation.seqNum ?? 'anchor'}
            </code>
            : {verifyResult.firstViolation.message}
          </p>
          <p className="mt-1 text-xs">
            Per ledger-tamper-response runbook: do not overwrite, re-index, or delete rows. Preserve
            this JSON response and compare external WORM anchor receipts.
          </p>
        </NoticeBanner>
      ) : null}

      {/* Tabs */}
      <div className="flex items-center justify-between gap-4 border-b border-rule">
        <div className="flex items-center gap-1">
          {(['ledger', 'audit'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => {
                setActiveTab(tab);
              }}
              className={`border-b-2 px-3 py-2 text-sm font-medium transition-colors ${
                activeTab === tab
                  ? 'border-cobalt text-ink'
                  : 'border-transparent text-ink-secondary hover:text-ink'
              }`}
            >
              {tab === 'ledger' ? 'Hash-chain events' : 'Audit log'}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => {
            void (activeTab === 'ledger' ? ledgerQuery.refetch() : auditQuery.refetch());
          }}
          className="vajra-press inline-flex items-center gap-1.5 rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-xs font-medium text-ink-secondary hover:text-ink"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
          <span>Refresh</span>
        </button>
      </div>

      {activeTab === 'ledger' ? (
        <div ref={spineRef} className="relative border border-rule bg-sheet">
          <div
            aria-hidden="true"
            className={`ledger-verify-beam pointer-events-none absolute left-[10px] top-[38px] z-20 h-[2px] w-[26px] opacity-0 ${
              verifyResult?.intact === false ? 'bg-oxblood' : 'bg-malachite'
            }`}
          />
          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-rail text-xs font-semibold text-ink-secondary">
                  <th className="w-[46px] px-2 py-2.5" aria-label="Chain spine" />
                  <th className="px-3 py-2.5 text-right">Seq</th>
                  <th className="px-3 py-2.5">Event type</th>
                  <th className="px-3 py-2.5">Outcome</th>
                  <th className="px-3 py-2.5">prevHash to eventHash</th>
                  <th className="px-3 py-2.5">Trace ID</th>
                  <th className="px-3 py-2.5 text-right">Occurred</th>
                </tr>
              </thead>
              <tbody className="relative">
                {ledgerQuery.isError ? (
                  <tr>
                    <td colSpan={7} className="px-14 py-8 text-sm text-oxblood">
                      {ledgerQuery.error instanceof Error
                        ? ledgerQuery.error.message
                        : 'Ledger unavailable.'}
                    </td>
                  </tr>
                ) : events.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-14 py-8 text-sm text-ink-secondary">
                      {ledgerQuery.isLoading
                        ? 'Loading ledger chain...'
                        : 'No ledger events recorded yet.'}
                    </td>
                  </tr>
                ) : (
                  events.map((ev, rowIdx) => {
                    const isViolation = violatedSeq !== null && ev.seqNum === violatedSeq;
                    const isFirst = rowIdx === 0;
                    const isLast = rowIdx === events.length - 1;
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => {
                          setSelectedLedgerEvent(ev);
                        }}
                        className={`vajra-hover-row cursor-pointer border-b border-rule last:border-b-0 ${
                          isViolation ? 'bg-oxblood-soft/60' : ''
                        }`}
                      >
                        <td className="relative w-[46px] px-2 py-3">
                          {events.length > 1 ? (
                            <span
                              aria-hidden="true"
                              className={`pointer-events-none absolute left-1/2 w-[2px] -translate-x-1/2 transition-colors duration-300 ${spineColor} ${
                                isFirst
                                  ? 'bottom-0 top-1/2'
                                  : isLast
                                    ? 'bottom-1/2 top-0'
                                    : 'bottom-0 top-0'
                              }`}
                            />
                          ) : null}
                          <span
                            aria-hidden="true"
                            className={`relative z-10 mx-auto block h-2.5 w-2.5 rounded-full border-2 border-sheet ${
                              isViolation
                                ? 'bg-oxblood'
                                : verifyResult?.intact
                                  ? 'bg-malachite'
                                  : 'bg-ink-secondary'
                            }`}
                          />
                        </td>
                        <td className="px-3 py-3 text-right font-mono text-xs text-ink tabular-nums">
                          {String(ev.seqNum)}
                        </td>
                        <td className="px-3 py-3 font-medium text-ink">{ev.eventType}</td>
                        <td className="px-3 py-3">
                          <Stamp
                            tone={
                              ev.outcome === 'BLOCK'
                                ? 'oxblood'
                                : ev.outcome === 'REQUIRE_HUMAN_APPROVAL'
                                  ? 'ochre'
                                  : 'neutral'
                            }
                          >
                            {ev.outcome}
                          </Stamp>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-ink-secondary">
                          {shortHash(ev.prevHash)} / {shortHash(ev.eventHash)}
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-ink-tertiary">
                          {ev.traceId ? ev.traceId.slice(0, 12) : '—'}
                        </td>
                        <td className="px-3 py-3 text-right text-xs text-ink-secondary tabular-nums">
                          {new Date(ev.occurredAt).toLocaleTimeString()}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between border-t border-rule bg-paper px-4 py-2.5 text-xs">
            <button
              type="button"
              disabled={afterSeq === undefined}
              onClick={() => {
                setAfterSeq(undefined);
              }}
              className="vajra-press rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-ink disabled:opacity-40"
            >
              Reset to start
            </button>
            <button
              type="button"
              disabled={!ledgerQuery.data?.nextAfterSeq}
              onClick={() => {
                if (ledgerQuery.data?.nextAfterSeq) {
                  setAfterSeq(ledgerQuery.data.nextAfterSeq);
                }
              }}
              className="vajra-press rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-ink disabled:opacity-40"
            >
              Next page
            </button>
          </div>
        </div>
      ) : (
        <div className="overflow-x-auto border border-rule bg-sheet">
          <table className="w-full min-w-[700px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-rule bg-rail text-xs font-semibold text-ink-secondary">
                <th className="px-4 py-2.5">Event type</th>
                <th className="px-4 py-2.5">Outcome</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Policy version</th>
                <th className="px-4 py-2.5 text-right">Created</th>
              </tr>
            </thead>
            <tbody>
              {auditQuery.isError ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-sm text-oxblood">
                    {auditQuery.error instanceof Error
                      ? auditQuery.error.message
                      : 'Audit log unavailable.'}
                  </td>
                </tr>
              ) : (auditQuery.data?.items ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-sm text-ink-secondary">
                    {auditQuery.isLoading ? 'Loading audit log...' : 'No audit events recorded.'}
                  </td>
                </tr>
              ) : (
                (auditQuery.data?.items ?? []).map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => {
                      setSelectedAuditEvent(item);
                    }}
                    className="vajra-hover-row cursor-pointer border-b border-rule last:border-b-0"
                  >
                    <td className="px-4 py-3 font-medium text-ink">{item.eventType}</td>
                    <td className="px-4 py-3 text-ink-secondary">{item.outcome}</td>
                    <td className="px-4 py-3 text-xs text-ink-secondary">{item.actorType}</td>
                    <td className="px-4 py-3 font-mono text-xs text-ink-secondary">
                      {item.policyVersion ?? '—'}
                    </td>
                    <td className="px-4 py-3 text-right text-xs text-ink-secondary tabular-nums">
                      {new Date(item.createdAt).toLocaleTimeString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <div className="flex items-center justify-between border-t border-rule bg-paper px-4 py-2.5 text-xs">
            <button
              type="button"
              disabled={auditCursor === undefined}
              onClick={() => {
                setAuditCursor(undefined);
              }}
              className="vajra-press rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-ink disabled:opacity-40"
            >
              First page
            </button>
            <button
              type="button"
              disabled={!auditQuery.data?.nextCursor}
              onClick={() => {
                if (auditQuery.data?.nextCursor) {
                  setAuditCursor(auditQuery.data.nextCursor);
                }
              }}
              className="vajra-press rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-ink disabled:opacity-40"
            >
              Next page
            </button>
          </div>
        </div>
      )}

      {/* Operational Prometheus metrics ribbon */}
      <section aria-label="Operational metrics" className="space-y-2">
        <div className="flex items-baseline justify-between">
          <h2 className="text-sm font-semibold text-ink">Sentinel operational counters</h2>
          <span className="font-mono text-xs text-ink-tertiary">GET /v1/metrics</span>
        </div>
        <div className="grid grid-cols-2 border border-rule bg-sheet sm:grid-cols-3 lg:grid-cols-6">
          {[
            ['Requests', m ? String(m.requestsTotal) : '—'],
            ['5xx errors', m ? String(m.errorsTotal) : '—'],
            ['Provider fails', m ? String(m.providerFailuresTotal) : '—'],
            [
              'Fast / Agentic',
              m ? `${String(m.routeFastPathTotal)} / ${String(m.routeAgenticTotal)}` : '—',
            ],
            [
              'Blocks / Appr / Redact',
              m
                ? `${String(m.blocksTotal)} / ${String(m.approvalsTotal)} / ${String(m.redactionsTotal)}`
                : '—',
            ],
            [
              'Tokens (last ms)',
              m
                ? `${m.tokensTotal.toLocaleString()} (${m.lastRequestDurationMs.toFixed(1)} ms)`
                : '—',
            ],
          ].map(([label, val], idx) => (
            <div
              key={label}
              className={`border-b border-rule px-3.5 py-2.5 lg:border-b-0 ${idx % 2 === 0 ? 'border-r' : 'sm:border-r'} ${idx === 5 ? 'lg:border-r-0' : 'lg:border-r'}`}
            >
              <div className="text-xs text-ink-secondary">{label}</div>
              <div className="mt-1 text-sm font-semibold text-ink tabular-nums">{val}</div>
            </div>
          ))}
        </div>
      </section>

      <InspectorSheet
        open={selectedLedgerEvent !== null}
        onClose={() => {
          setSelectedLedgerEvent(null);
        }}
        title={
          selectedLedgerEvent ? `Ledger event #${String(selectedLedgerEvent.seqNum)}` : 'Event'
        }
        subtitle={selectedLedgerEvent?.eventType}
      >
        {selectedLedgerEvent ? (
          <div className="space-y-4">
            <dl className="divide-y divide-rule border border-rule bg-paper text-xs">
              {[
                ['Event ID', selectedLedgerEvent.id],
                ['Occurred', selectedLedgerEvent.occurredAt],
                ['Outcome', selectedLedgerEvent.outcome],
                ['Trace ID', selectedLedgerEvent.traceId ?? '—'],
                ['Policy version', selectedLedgerEvent.policyVersion ?? '—'],
                ['Detector version', selectedLedgerEvent.detectorVersion ?? '—'],
                ['Router version', selectedLedgerEvent.routerVersion ?? '—'],
                ['Agent version', selectedLedgerEvent.agentVersion ?? '—'],
                ['prevHash', selectedLedgerEvent.prevHash],
                ['eventHash', selectedLedgerEvent.eventHash],
                ['Signing key ID', selectedLedgerEvent.signingKeyId ?? 'unanchored'],
              ].map(([k, v]) => (
                <div key={k} className="space-y-1 px-3 py-2">
                  <dt className="font-medium text-ink-secondary">{k}</dt>
                  <dd className="break-all font-mono text-ink">{v}</dd>
                </div>
              ))}
            </dl>
            <div>
              <h3 className="text-xs font-semibold text-ink-secondary">Scrubbed metadata</h3>
              <pre className="mt-1.5 overflow-x-auto border border-rule bg-paper p-3 font-mono text-[11px] text-ink">
                {JSON.stringify(selectedLedgerEvent.metadata, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </InspectorSheet>

      <InspectorSheet
        open={selectedAuditEvent !== null}
        onClose={() => {
          setSelectedAuditEvent(null);
        }}
        title={selectedAuditEvent?.eventType ?? 'Audit event'}
        subtitle={selectedAuditEvent?.id}
      >
        {selectedAuditEvent ? (
          <pre className="overflow-x-auto border border-rule bg-paper p-3 font-mono text-[11px] text-ink">
            {JSON.stringify(selectedAuditEvent, null, 2)}
          </pre>
        ) : null}
      </InspectorSheet>
    </div>
  );
}
