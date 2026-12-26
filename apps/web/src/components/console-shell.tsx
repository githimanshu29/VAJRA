'use client';

import { useQuery, useQueryClient } from '@tanstack/react-query';
import { createContext, useContext } from 'react';
import { Brand } from './brand';
import {
  FilePenLine,
  UserRoundCheck,
  Fingerprint,
  Shredder,
  Network,
  ChartNoAxesCombined,
  Menu,
  X,
  LogOut,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState, type ReactNode } from 'react';
import type { HealthStatusPayload } from '@/lib/ui-types';

interface SessionMeResponse {
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly tenantId: string;
    readonly role: 'viewer' | 'reviewer' | 'admin';
    readonly expiresAt: string;
  };
}

const Role = createContext<SessionMeResponse['user']['role']>('viewer');
export function useRole() {
  return useContext(Role);
}
const CONSOLE_NAV = [
  { href: '/desk', label: 'Request desk', icon: FilePenLine },
  { href: '/approvals', label: 'Approvals', icon: UserRoundCheck },
  { href: '/ledger', label: 'Ledger', icon: Fingerprint },
  { href: '/deletions', label: 'Erasure', icon: Shredder },
  { href: '/providers', label: 'Providers', icon: Network },
  { href: '/benchmarks', label: 'Benchmarks', icon: ChartNoAxesCombined },
] as const;

export function ConsoleShell({ children }: { readonly children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const [menuOpen, setMenuOpen] = useState(false);

  const meQuery = useQuery<SessionMeResponse | null>({
    queryKey: ['vajra-auth-me'],
    queryFn: async () => {
      const res = await fetch('/api/auth/me', { cache: 'no-store' });
      if (res.status === 401) return null;
      if (!res.ok) throw new Error('auth_unavailable');
      return (await res.json()) as SessionMeResponse;
    },
    retry: false,
    staleTime: 0,
    refetchInterval: 60000,
  });

  useEffect(() => {
    if (meQuery.isFetched && meQuery.data === null) {
      router.replace('/login');
    }
  }, [meQuery.data, meQuery.isFetched, router]);

  useEffect(() => {
    setMenuOpen(false);
  }, [pathname]);

  const healthQuery = useQuery<HealthStatusPayload>({
    queryKey: ['vajra-health'],
    queryFn: async () => {
      const res = await fetch('/api/vajra/health', { cache: 'no-store' });
      return (await res.json()) as HealthStatusPayload;
    },
    enabled: !!meQuery.data,
    refetchInterval: 15_000,
    retry: false,
  });

  const [error, setError] = useState(false);
  const handleSignOut = async () => {
    try {
      const response = await fetch('/api/auth/logout', { method: 'POST' });
      if (!response.ok) throw new Error();
      queryClient.clear();
      router.replace('/login');
    } catch {
      setError(true);
    }
  };

  if (meQuery.isError)
    return (
      <div className="wrap stack">
        <Brand />
        <p role="alert">Couldn’t verify your session.</p>
        <button className="primary" onClick={() => void meQuery.refetch()}>
          Try again
        </button>
      </div>
    );
  if (!meQuery.data)
    return (
      <p role="status" className="wrap">
        Checking your session…
      </p>
    );
  const { user } = meQuery.data;
  return (
    <Role.Provider value={user.role}>
      <div className="workspace">
        <aside>
          <div className="between">
            <Brand />
            <button
              className="menu"
              aria-expanded={menuOpen}
              aria-label="Toggle navigation"
              onClick={() => {
                setMenuOpen(!menuOpen);
              }}
            >
              {menuOpen ? <X /> : <Menu />}
            </button>
          </div>
          <div className={menuOpen ? 'sidebar opened' : 'sidebar'}>
            <nav aria-label="Workspace">
              {CONSOLE_NAV.map(({ href, label, icon: Icon }) => (
                <Link
                  href={href}
                  key={href}
                  onClick={() => {
                    setMenuOpen(false);
                  }}
                  aria-current={href === pathname ? 'page' : undefined}
                >
                  <Icon size={18} />
                  {label}
                </Link>
              ))}
            </nav>
            <div className="profile">
              <b>{user.email}</b>
              <small>
                {user.role} · {user.tenantId}
              </small>
              <button onClick={handleSignOut}>
                <LogOut size={16} /> Sign out
              </button>
              {error ? <p role="alert">Could not sign out. Retry.</p> : null}
            </div>
          </div>
        </aside>
        <main>
          <div className="between top">
            <small>
              {healthQuery.isLoading
                ? 'Checking gateway…'
                : healthQuery.data?.ready
                  ? 'Gateway ready'
                  : 'Gateway unavailable'}
              · {healthQuery.data?.envLabel}
            </small>
            <Link href="/story">Public demo ↗</Link>
          </div>
          {children}
        </main>
      </div>
    </Role.Provider>
  );
}
