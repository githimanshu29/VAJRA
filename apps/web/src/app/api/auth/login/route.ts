import { z } from 'zod';
import {
  attachSessionCookies,
  auditDashboardEvent,
  checkLoginRateLimit,
  loadDashboardAuthConfig,
  mintSessionToken,
  validateSameOriginCsrf,
  verifyDashboardPassword,
} from '@/lib/auth';
import { bffError, jsonNoStore } from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

const loginSchema = z.strictObject({
  email: z.email().transform((s) => s.toLowerCase()),
  password: z.string().min(1).max(256),
});

export async function POST(req: Request) {
  const cfg = loadDashboardAuthConfig();
  if (!cfg.ok) {
    return bffError(503, 'dashboard_auth_unconfigured', cfg.reason);
  }

  // Same-origin check only if cross-site header/Origin mismatch is sent on login.
  const secFetchSite = req.headers.get('sec-fetch-site');
  if (secFetchSite === 'cross-site' || req.headers.get('origin') !== null) {
    const csrf = validateSameOriginCsrf(req);
    if (!csrf.ok) return csrf.response;
  }

  const clientKey = req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'local';
  if (!checkLoginRateLimit(clientKey)) {
    auditDashboardEvent({
      action: 'login',
      outcome: 'deny',
      path: '/api/auth/login',
      reason: 'rate_limited',
    });
    return bffError(429, 'rate_limited', 'Too many login attempts; retry later.');
  }

  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return bffError(400, 'malformed_json', 'Login payload must be valid JSON.');
  }

  const parsed = loginSchema.safeParse(raw);
  if (!parsed.success) {
    return bffError(400, 'invalid_credentials_payload', 'Valid email and password are required.');
  }

  const user = cfg.config.users.find((u) => u.email === parsed.data.email);
  if (!user || !verifyDashboardPassword(parsed.data.password, user.passwordHash)) {
    auditDashboardEvent({
      action: 'login',
      outcome: 'deny',
      path: '/api/auth/login',
      reason: 'invalid_credentials',
    });
    return bffError(401, 'invalid_credentials', 'Invalid email or password.');
  }

  const { token, session } = mintSessionToken(
    user,
    cfg.config.sessionSecret,
    cfg.config.ttlSeconds,
  );
  const res = jsonNoStore(
    {
      user: {
        id: session.sub,
        email: session.email,
        tenantId: session.tenantId,
        role: session.role,
        expiresAt: new Date(session.exp * 1000).toISOString(),
      },
    },
    200,
  );
  attachSessionCookies(res, token, cfg.config.ttlSeconds, cfg.config.secureCookies);
  auditDashboardEvent({
    action: 'login',
    outcome: 'allow',
    path: '/api/auth/login',
    userId: session.sub,
    tenantId: session.tenantId,
    role: session.role,
  });
  return res;
}
