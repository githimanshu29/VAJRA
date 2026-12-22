'use client';

import { useQueryClient } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { useState, type SubmitEvent } from 'react';
import { NoticeBanner } from '@/components/notice-banner';

export default function LoginPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: SubmitEvent<HTMLFormElement>) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      const json = (await res.json().catch(() => null)) as {
        error?: { message?: string };
      } | null;
      if (!res.ok) {
        setError(json?.error?.message ?? 'Sign-in failed.');
        return;
      }
      // Drop any stale cached `vajra-auth-me: null` from the pre-login redirect.
      queryClient.clear();
      router.replace('/desk');
      router.refresh();
    } catch {
      setError('Could not reach dashboard authentication endpoint.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-[440px] space-y-6 py-12">
      <div className="border-b border-rule pb-4">
        <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">Sign in to VAJRA</h1>
        <p className="mt-1 text-sm text-ink-secondary">
          Authenticate with your operator account. Sentinel service credentials stay strictly on the
          server and are never exposed to the browser.
        </p>
      </div>

      {error !== null ? (
        <NoticeBanner tone="oxblood" title="Authentication denied">
          {error}
        </NoticeBanner>
      ) : null}

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        <div>
          <label htmlFor="login-email" className="block text-xs font-medium text-ink-secondary">
            Email
          </label>
          <input
            id="login-email"
            type="email"
            required
            autoComplete="username"
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
            }}
            className="mt-1 w-full rounded border border-rule bg-surface px-3 py-2 text-sm text-ink"
          />
        </div>
        <div>
          <label htmlFor="login-password" className="block text-xs font-medium text-ink-secondary">
            Password
          </label>
          <input
            id="login-password"
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
            className="mt-1 w-full rounded border border-rule bg-surface px-3 py-2 text-sm text-ink"
          />
        </div>
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded bg-ink px-4 py-2 text-sm font-medium text-canvas disabled:opacity-60"
        >
          {submitting ? 'Signing in...' : 'Sign in'}
        </button>
      </form>
    </div>
  );
}
