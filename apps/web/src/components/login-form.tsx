'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState, type SubmitEvent } from 'react';
import { Brand } from './brand';
import { useQueryClient } from '@tanstack/react-query';

export function LoginForm() {
  const cache = useQueryClient();
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: SubmitEvent<HTMLFormElement>) => {
    e.preventDefault();
    setSubmitting(true);
    setErrorMsg(null);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: email.trim(), password }),
      });
      const json = (await res.json().catch(() => null)) as {
        error?: { message?: string };
      } | null;

      if (!res.ok) {
        setErrorMsg(json?.error?.message ?? `Sign-in failed (HTTP ${String(res.status)}).`);
        return;
      }

      setPassword('');
      cache.clear();
      router.replace('/desk');
    } catch {
      setErrorMsg('Unable to reach the dashboard authentication endpoint.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="login wrap">
      <header className="mast">
        <Brand />
        <Link href="/story">Back to demo ↗</Link>
      </header>
      <section>
        <h1>Operator sign-in</h1>
        <p>Access your workspace to review requests and inspect the ledger.</p>
        <form className="stack" onSubmit={handleSubmit}>
          <label>
            Operator email
            <input
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
              }}
            />
          </label>
          <label>
            Password
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
              }}
            />
          </label>
          {errorMsg ? <p role="alert">{errorMsg}</p> : null}
          <button className="primary" type="submit" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
        <small>
          Here for the demo? <Link href="/story">Try it without signing in</Link>
        </small>
      </section>
    </main>
  );
}
