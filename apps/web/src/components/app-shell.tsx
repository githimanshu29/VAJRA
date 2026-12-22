'use client';

import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { ProvidersListResponse } from '@vajra/shared-types';
import {
  BarChart3,
  BookOpenCheck,
  Eraser,
  LogOut,
  Menu,
  Moon,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  X,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState, type ReactNode } from 'react';
import type { HealthStatusPayload } from '@/lib/ui-types';
import { useTheme } from './providers';
import { VajraSeal } from './vajra-seal';

interface SessionMeResponse {
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly tenantId: string;
    readonly role: 'viewer' | 'reviewer' | 'admin';
    readonly expiresAt: string;
  };
}

const NAV_ITEMS = [
  { href: '/desk', label: 'Desk', icon: SlidersHorizontal },
  { href: '/approvals', label: 'Queue', icon: ShieldCheck },
  { href: '/ledger', label: 'Ledger', icon: BookOpenCheck },
  { href: '/deletions', label: 'Erasure', icon: Eraser },
  { href: '/providers', label: 'Vendors', icon: Server },
  { href: '/benchmarks', label: 'Bench', icon: BarChart3 },
] as const;

function formatCooldown(cooldownUntil: string | null, nowMs: number): string | null {
  if (!cooldownUntil) return null;
  const target = Date.parse(cooldownUntil);
  if (!Number.isFinite(target) || target <= nowMs) return null;
  const seconds = Math.ceil((target - nowMs) / 1000);
  return `${String(seconds)}s`;
}

export function AppShell({ children }: { readonly children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { theme, toggleTheme } = useTheme();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const isLoginPage = pathname === '/login';

  const meQuery = useQuery<SessionMeResponse | null>({
    queryKey: ['vajra-auth-me'],
    queryFn: async () => {
      const res = await fetch('/api/auth/me', { cache: 'no-store' });
      if (res.status === 401) {
        return null;
      }
      if (!res.ok) {
        throw new Error('auth_unavailable');
      }
      return (await res.json()) as SessionMeResponse;
    },
    enabled: !isLoginPage,
    retry: false,
    staleTime: 30_000,
  });

  useEffect(() => {
    if (!isLoginPage && meQuery.isFetched && meQuery.data === null) {
      router.replace('/login');
    }
  }, [isLoginPage, meQuery.isFetched, meQuery.data, router]);

  const isAuthenticated = Boolean(meQuery.data?.user);

  const healthQuery = useQuery<HealthStatusPayload>({
    queryKey: ['vajra-health'],
    queryFn: async () => {
      const res = await fetch('/api/vajra/health', { cache: 'no-store' });
      return (await res.json()) as HealthStatusPayload;
    },
    refetchInterval: 15_000,
  });

  const providersQuery = useQuery<ProvidersListResponse>({
    queryKey: ['vajra-providers'],
    queryFn: async () => {
      const res = await fetch('/api/vajra/providers', { cache: 'no-store' });
      if (res.status === 401) {
        router.replace('/login');
        throw new Error('unauthenticated');
      }
      if (!res.ok) {
        throw new Error('providers_unavailable');
      }
      return (await res.json()) as ProvidersListResponse;
    },
    enabled: !isLoginPage && isAuthenticated,
    refetchInterval: 15_000,
    retry: false,
  });

  const handleSignOut = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } finally {
      queryClient.clear();
      router.replace('/login');
    }
  };

  const hasCooldown = (providersQuery.data?.providers ?? []).some((p) => p.status === 'cooldown');

  useEffect(() => {
    if (!hasCooldown) return;
    const id = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      clearInterval(id);
    };
  }, [hasCooldown]);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  const health = healthQuery.data;
  const gatewayState = !health
    ? 'CHECKING'
    : health.live && health.ready && health.configured
      ? 'LIVE'
      : health.live && !health.configured
        ? 'KEY MISSING'
        : health.live
          ? 'NOT READY'
          : 'OFFLINE';

  const gatewayDotColor =
    gatewayState === 'LIVE'
      ? 'bg-malachite'
      : gatewayState === 'KEY MISSING' || gatewayState === 'NOT READY'
        ? 'bg-ochre'
        : gatewayState === 'OFFLINE'
          ? 'bg-oxblood'
          : 'bg-ink-tertiary';

  const renderNav = () => (
    <div className="flex h-full flex-col justify-between bg-rail">
      <div>
        <div className="flex h-11 items-center justify-between border-b border-rule px-4">
          <Link
            href="/desk"
            className="flex items-center gap-2.5 text-sm font-bold tracking-[0.08em] text-ink"
          >
            <VajraSeal className="h-[18px] w-[18px] text-cobalt" />
            <span>VAJRA</span>
          </Link>
          <button
            type="button"
            onClick={() => {
              setMobileOpen(false);
            }}
            aria-label="Close navigation"
            className="inline-flex h-7 w-7 items-center justify-center rounded-[2px] text-ink-secondary lg:hidden"
          >
            <X className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>

        <nav aria-label="Primary navigation" className="px-2 py-3">
          <ul className="space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    className={`relative flex items-center gap-2.5 rounded-[2px] px-3 py-2 text-sm font-medium transition-colors ${
                      active
                        ? 'bg-sheet text-ink'
                        : 'text-ink-secondary hover:bg-sheet/55 hover:text-ink'
                    }`}
                  >
                    {active ? (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-1 left-0 top-1 w-[3px] bg-cobalt"
                      />
                    ) : null}
                    <Icon
                      className={`h-4 w-4 shrink-0 ${active ? 'text-cobalt' : 'text-ink-tertiary'}`}
                      strokeWidth={1.5}
                    />
                    <span>{item.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
      </div>

      <div className="border-t border-rule px-4 py-3 text-xs text-ink-secondary">
        <div className="flex items-center justify-between py-1">
          <span>Policy</span>
          <span className="font-mono text-ink">
            {providersQuery.data?.policyVersion ?? 'default-deny'}
          </span>
        </div>
        <div className="flex items-center justify-between py-1">
          <span>Env</span>
          <span className="font-mono text-ink">{health?.envLabel ?? 'DEV'}</span>
        </div>
        {meQuery.data?.user ? (
          <div className="mt-2 border-t border-rule pt-2">
            <p className="truncate font-mono text-[11px] text-ink" title={meQuery.data.user.email}>
              {meQuery.data.user.email}
            </p>
            <div className="mt-1 flex items-center justify-between">
              <span className="uppercase tracking-[0.06em] text-[10px] text-ink-tertiary">
                {meQuery.data.user.role}
              </span>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="inline-flex items-center gap-1 rounded-[2px] border border-rule bg-sheet px-2 py-0.5 text-[11px] font-medium text-ink hover:border-rule-strong"
              >
                <LogOut className="h-3 w-3" strokeWidth={1.5} />
                <span>Sign out</span>
              </button>
            </div>
          </div>
        ) : null}
        <button
          type="button"
          onClick={toggleTheme}
          className="vajra-press mt-2.5 flex w-full items-center justify-between rounded-[2px] border border-rule bg-sheet px-2.5 py-1.5 text-xs font-medium text-ink"
        >
          <span>{theme === 'light' ? 'Iron-Slate mode' : 'Daylight paper'}</span>
          {theme === 'light' ? (
            <Moon className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.5} />
          ) : (
            <Sun className="h-3.5 w-3.5 text-ink-secondary" strokeWidth={1.5} />
          )}
        </button>
      </div>
    </div>
  );

  if (isLoginPage) {
    return (
      <div className="min-h-screen w-full bg-paper text-ink">
        <main className="mx-auto max-w-[1160px] px-4 py-8">{children}</main>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen w-full bg-paper text-ink">
      {/* Desktop fixed left rail */}
      <aside className="sticky top-0 hidden h-screen w-[216px] shrink-0 border-r border-rule lg:block">
        {renderNav()}
      </aside>

      {/* Mobile slide-in navigation drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <button
            type="button"
            aria-label="Close navigation menu"
            onClick={() => {
              setMobileOpen(false);
            }}
            className="fixed inset-0 bg-[#162028]/35"
          />
          <aside className="relative z-10 h-full w-[224px] border-r border-rule-strong bg-rail">
            {renderNav()}
          </aside>
        </div>
      ) : null}

      {/* Main sheet column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top 44px horizontal provider departure strip */}
        <header className="sticky top-0 z-30 flex h-11 items-center justify-between gap-4 border-b border-rule bg-sheet px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => {
                setMobileOpen(true);
              }}
              aria-label="Open navigation menu"
              className="vajra-press inline-flex h-7 w-7 items-center justify-center rounded-[2px] border border-rule bg-paper text-ink lg:hidden"
            >
              <Menu className="h-4 w-4" strokeWidth={1.5} />
            </button>

            <div className="flex shrink-0 items-center gap-2 text-xs font-semibold tracking-[0.02em] text-ink">
              <span aria-hidden="true" className={`h-2 w-2 rounded-full ${gatewayDotColor}`} />
              <span>Gateway: {gatewayState}</span>
            </div>
          </div>

          <div className="flex min-w-0 items-center gap-2 overflow-x-auto text-xs tabular-nums">
            <span className="hidden shrink-0 text-ink-tertiary sm:inline">Provider strip</span>
            <Link
              href="/providers"
              className="flex shrink-0 items-center gap-2 rounded-[2px] border border-rule bg-paper px-2.5 py-1 text-ink hover:border-rule-strong"
            >
              <span className="font-semibold text-cobalt">
                {(providersQuery.data?.defaultProvider ?? 'auto').toUpperCase()}
              </span>
              {(providersQuery.data?.providers ?? []).length > 0 ? (
                (providersQuery.data?.providers ?? []).map((p) => {
                  const cd = formatCooldown(p.cooldownUntil, nowMs);
                  const toneClass =
                    p.status === 'available'
                      ? 'text-malachite'
                      : p.status === 'cooldown'
                        ? 'text-ochre'
                        : 'text-ink-tertiary';
                  return (
                    <span
                      key={p.id}
                      className="flex items-center gap-1 border-l border-rule pl-2 font-medium"
                    >
                      <span className="text-ink">{p.id.toUpperCase()}</span>
                      <span className={toneClass}>
                        {cd ? `cd ${cd}` : p.status === 'available' ? 'ok' : p.status}
                      </span>
                    </span>
                  );
                })
              ) : (
                <span className="border-l border-rule pl-2 text-ink-tertiary">
                  {providersQuery.isError ? 'policy offline' : 'checking'}
                </span>
              )}
            </Link>
          </div>
        </header>

        <main className="min-w-0 flex-1 px-4 py-6 lg:px-8">{children}</main>
      </div>
    </div>
  );
}
