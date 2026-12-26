import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { LoginForm } from '@/components/login-form';
import { loadDashboardAuthConfig, SESSION_COOKIE_NAME, verifySessionToken } from '@/lib/auth';

export const dynamic = 'force-dynamic';

export default async function LoginPage() {
  const cfg = loadDashboardAuthConfig();
  if (cfg.ok) {
    const cookieStore = await cookies();
    const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
    if (verifySessionToken(rawToken, cfg.config.sessionSecret) !== null) {
      redirect('/desk');
    }
  }

  return <LoginForm />;
}
