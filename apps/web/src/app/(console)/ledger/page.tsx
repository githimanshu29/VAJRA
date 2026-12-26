'use client';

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
import Link from 'next/link';
import { useState } from 'react';

import { CopyAction } from '@/components/controls';
import type { MetricsPayload } from '@/lib/ui-types';

function shortHash(value: string): string {
  return value.length > 16 ? `${value.slice(0, 10)}…${value.slice(-6)}` : value;
}

export default function LedgerPage() {
  const [activeTab, setActiveTab] = useState<'ledger' | 'audit'>('ledger');
  const [afterSeq, setAfterSeq] = useState<number | undefined>(undefined);
  const [auditCursor, setAuditCursor] = useState<string | undefined>(undefined);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<LedgerVerifyResponse | null>(null);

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
    retry: false,
  });

  const verifyMutation = useMutation({
    onMutate: () => {
      setVerifyResult(null);
    },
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
    },
  });

  const events: readonly LedgerEventRecord[] = ledgerQuery.data?.items ?? [];
  const auditItems: readonly AuditEventRecord[] = auditQuery.data?.items ?? [];
  const violatedSeq = verifyResult?.firstViolation?.seqNum ?? null;
  const m = metricsQuery.data?.metrics;

  const showingLedger = activeTab === 'ledger';
  const query = showingLedger ? ledgerQuery : auditQuery;
  return (
    <>
      <h1>Ledger</h1>
      <div className="between">
        <p>Inspect the records and verify the chain against its signed anchors.</p>
        <button
          className="primary"
          disabled={verifyMutation.isPending}
          onClick={() => {
            verifyMutation.mutate();
          }}
        >
          {verifyMutation.isPending ? 'Verifying…' : 'Verify ledger'}
        </button>
      </div>
      {verifyMutation.isError ? <p role="alert">{verifyMutation.error.message}</p> : null}
      {verifyResult ? (
        <section className="sheet" role="status">
          <h3 className={verifyResult.intact ? '' : 'danger'}>{verifyResult.status}</h3>
          <p>
            {verifyResult.verifiedEventCount}{' '}
            {verifyResult.verifiedEventCount === 1 ? 'event' : 'events'} ·{' '}
            {verifyResult.verifiedAnchorCount}{' '}
            {verifyResult.verifiedAnchorCount === 1 ? 'anchor' : 'anchors'} verified
          </p>
          <small>
            {verifyResult.externalAnchorsChecked
              ? 'External anchors checked'
              : 'External anchors unchecked'}{' '}
            · {verifyResult.signaturesChecked ? 'Signatures checked' : 'Signatures unchecked'}
          </small>
          {verifyResult.firstViolation ? (
            <p className="danger">
              First violation {violatedSeq ?? 'at anchor'} · {verifyResult.firstViolation.code} ·{' '}
              {verifyResult.firstViolation.message}
            </p>
          ) : null}
        </section>
      ) : null}
      <details>
        <summary>Gateway metrics</summary>
        {m ? (
          <dl>
            {Object.entries(m).map(([key, value]) => (
              <div className="row" key={key}>
                <dt>{key}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
        ) : (
          <p>{metricsQuery.isLoading ? 'Loading…' : 'Metrics unavailable'}</p>
        )}
      </details>
      <div className="between">
        <div className="actions">
          <button
            className="outline"
            aria-pressed={showingLedger}
            onClick={() => {
              setActiveTab('ledger');
            }}
          >
            Events
          </button>
          <button
            className="outline"
            aria-pressed={!showingLedger}
            onClick={() => {
              setActiveTab('audit');
            }}
          >
            Policy audit
          </button>
        </div>
        <button onClick={() => void query.refetch()}>Refresh</button>
      </div>
      {query.isError ? (
        <p role="alert">{query.error.message}</p>
      ) : query.isLoading ? (
        <p>Loading…</p>
      ) : !query.data?.items.length ? (
        <p>
          No entries on this page. <Link href="/desk">Open request desk</Link>
        </p>
      ) : (
        <ul className="sheet">
          {showingLedger
            ? events.map((ev) => (
                <li key={ev.id} className="row">
                  <div>
                    <b className={violatedSeq === ev.seqNum ? 'danger' : ''}>
                      #{ev.seqNum} · {ev.eventType} · {ev.outcome}
                    </b>
                    <small>{new Date(ev.occurredAt).toLocaleString()}</small>
                    <code>
                      {shortHash(ev.prevHash)} → {shortHash(ev.eventHash)}
                    </code>
                    {expandedId === ev.id ? (
                      <dl>
                        {Object.entries({
                          eventId: ev.id,
                          prevHash: ev.prevHash,
                          eventHash: ev.eventHash,
                          traceId: ev.traceId,
                          requestId: ev.requestId,
                        }).map(([k, v]) => (
                          <div key={k} className="row">
                            <dt>{k}</dt>
                            <dd>
                              <code>{v ?? '—'}</code>
                            </dd>
                            {v ? <CopyAction value={v} /> : null}
                          </div>
                        ))}
                      </dl>
                    ) : null}
                  </div>
                  <button
                    className="outline"
                    aria-expanded={expandedId === ev.id}
                    onClick={() => {
                      setExpandedId(expandedId === ev.id ? null : ev.id);
                    }}
                  >
                    {expandedId === ev.id ? 'Close' : 'Inspect'}
                  </button>
                </li>
              ))
            : auditItems.map((item) => (
                <li key={item.id} className="row">
                  <div>
                    <b>
                      {item.eventType} · {item.outcome}
                    </b>
                    <p>
                      {item.actorType} · {new Date(item.createdAt).toLocaleString()}
                    </p>
                    <code>
                      Request {item.requestId ?? '—'} · Policy {item.policyVersion ?? '—'}
                    </code>
                  </div>
                </li>
              ))}
        </ul>
      )}
      <div className="between">
        <button
          className="outline"
          disabled={showingLedger ? afterSeq === undefined : auditCursor === undefined}
          onClick={() => {
            if (showingLedger) setAfterSeq(undefined);
            else setAuditCursor(undefined);
          }}
        >
          First page
        </button>
        <button
          className="outline"
          disabled={showingLedger ? !ledgerQuery.data?.nextAfterSeq : !auditQuery.data?.nextCursor}
          onClick={() => {
            if (showingLedger) setAfterSeq(ledgerQuery.data?.nextAfterSeq ?? undefined);
            else setAuditCursor(auditQuery.data?.nextCursor ?? undefined);
          }}
        >
          Next page
        </button>
      </div>
    </>
  );
}
