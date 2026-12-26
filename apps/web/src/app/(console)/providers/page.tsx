'use client';

import { useQuery } from '@tanstack/react-query';
import { providersListResponseSchema, type ProvidersListResponse } from '@vajra/shared-types';
import { useEffect, useState } from 'react';

function cooldownSeconds(iso: string | null, nowMs: number): number | null {
  if (!iso) return null;
  const target = Date.parse(iso);
  if (!Number.isFinite(target) || target <= nowMs) return null;
  return Math.ceil((target - nowMs) / 1000);
}

export default function ProvidersPage() {
  const [nowMs, setNowMs] = useState(() => Date.now());

  const query = useQuery<ProvidersListResponse>({
    queryKey: ['vajra-providers-detail'],
    queryFn: async () => {
      const res = await fetch('/api/vajra/providers', { cache: 'no-store' });
      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? 'Failed to read provider policy.');
      }
      return providersListResponseSchema.parse(json);
    },
    refetchInterval: 10_000,
    retry: false,
  });

  const anyCooldown = (query.data?.providers ?? []).some((p) => p.status === 'cooldown');
  useEffect(() => {
    if (!anyCooldown) return;
    const id = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      clearInterval(id);
    };
  }, [anyCooldown]);

  const providers = query.data?.providers ?? [];

  return (
    <>
      <h1>Providers</h1>
      <p>
        Only providers on this list are eligible for routing and fallback. This view is read-only.
      </p>
      <div className="between">
        <span>
          Policy {query.data?.policyVersion ?? '—'} · Default {query.data?.defaultProvider ?? '—'}
        </span>
        <button
          className="outline"
          disabled={query.isFetching}
          onClick={() => void query.refetch()}
        >
          Refresh policy
        </button>
      </div>
      {query.isError ? (
        <p role="alert">{query.error.message}</p>
      ) : query.isLoading ? (
        <p>Checking policy…</p>
      ) : providers.length ? (
        <ul className="sheet">
          {providers.map((item) => {
            const seconds = cooldownSeconds(item.cooldownUntil, nowMs);
            return (
              <li key={item.id} className="row">
                <div>
                  <h3>{item.id}</h3>
                  <code>{item.model ?? 'No configured model'}</code>
                </div>
                <b>
                  {item.status} {seconds !== null ? String(seconds) + 's' : ''}
                </b>
              </li>
            );
          })}
        </ul>
      ) : (
        <p>No providers authorized. Requests default to denied.</p>
      )}
    </>
  );
}
