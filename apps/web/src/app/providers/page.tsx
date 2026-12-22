'use client';

import { useQuery } from '@tanstack/react-query';
import { providersListResponseSchema, type ProvidersListResponse } from '@vajra/shared-types';
import { RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { NoticeBanner } from '@/components/notice-banner';
import { providerStatusTone, Stamp } from '@/components/stamp';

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

  return (
    <div className="mx-auto max-w-[1040px] space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-rule pb-4">
        <div>
          <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">
            Vendor allowlist board
          </h1>
          <p className="mt-1 max-w-[66ch] text-sm text-ink-secondary">
            Live departure-strip status filtered strictly by the active tenant and application
            provider policy in{' '}
            <code className="font-mono text-xs text-ink">public.provider_policies</code>.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            void query.refetch();
          }}
          className="vajra-press inline-flex items-center gap-1.5 rounded-[2px] border border-rule-strong bg-sheet px-3 py-1.5 text-xs font-medium text-ink"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
          <span>Refresh status</span>
        </button>
      </div>

      <NoticeBanner title="Runtime console cannot expand provider allowlists">
        Caller preferences (<code className="font-mono text-xs text-ink">preferredProvider</code>,{' '}
        <code className="font-mono text-xs text-ink">allowProviderFallback</code>) may only narrow
        selection inside the registered allowlist. Modifying permissions requires an administrative
        migration on <code className="font-mono text-xs text-ink">public.provider_policies</code>{' '}
        under FORCE ROW LEVEL SECURITY.
      </NoticeBanner>

      {query.isError ? (
        <NoticeBanner tone="ochre" title="Provider policy unavailable">
          {query.error instanceof Error ? query.error.message : 'Unable to reach Sentinel.'}
        </NoticeBanner>
      ) : null}

      <div className="border border-rule bg-sheet">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule bg-rail px-4 py-2.5 text-xs">
          <div className="flex items-center gap-4">
            <span className="text-ink-secondary">
              Default routing:{' '}
              <strong className="font-mono text-cobalt">
                {(query.data?.defaultProvider ?? 'auto').toUpperCase()}
              </strong>
            </span>
            <span className="text-ink-secondary">
              Policy version:{' '}
              <strong className="font-mono text-ink">
                {query.data?.policyVersion ?? 'default-deny'}
              </strong>
            </span>
          </div>
          <span className="font-mono text-ink-tertiary">GET /v1/providers</span>
        </div>

        <div className="divide-y divide-rule">
          {query.isLoading ? (
            <div className="px-4 py-8 text-sm text-ink-secondary">Loading vendor policy...</div>
          ) : (query.data?.providers ?? []).length === 0 ? (
            <div className="px-4 py-8 text-sm text-ink-secondary">
              No authorized providers returned for this API key.
            </div>
          ) : (
            (query.data?.providers ?? []).map((p) => {
              const cd = cooldownSeconds(p.cooldownUntil, nowMs);
              return (
                <div
                  key={p.id}
                  className="grid grid-cols-1 items-center gap-3 px-4 py-4 sm:grid-cols-[120px_1fr_130px_168px]"
                >
                  <div className="font-semibold tracking-[0.03em] text-ink">
                    {p.id.toUpperCase()}
                  </div>
                  <div className="font-mono text-xs text-ink-secondary">
                    {p.model ?? 'no model assigned'}
                  </div>
                  <div>
                    <Stamp tone={providerStatusTone(p.status)}>{p.status.toUpperCase()}</Stamp>
                  </div>
                  <div className="whitespace-nowrap text-right font-mono text-xs text-ink-secondary tabular-nums">
                    {cd !== null
                      ? `cooldown ${String(cd)}s`
                      : p.configured
                        ? 'credentials loaded'
                        : 'unconfigured'}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
