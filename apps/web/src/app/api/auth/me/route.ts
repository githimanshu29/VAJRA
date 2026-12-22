import {
  loadDashboardAuthConfig,
  parseCookies,
  SESSION_COOKIE_NAME,
  verifySessionToken,
} from '@/lib/auth';
import { bffError, jsonNoStore } from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export function GET(req: Request) {
  const cfg = loadDashboardAuthConfig();
  if (!cfg.ok) {
    return bffError(503, 'dashboard_auth_unconfigured', cfg.reason);
  }
  const cookies = parseCookies(req.headers.get('cookie'));
  const session = verifySessionToken(cookies[SESSION_COOKIE_NAME], cfg.config.sessionSecret);
  if (session === null) {
    return bffError(401, 'unauthenticated', 'Not signed in.');
  }
  return jsonNoStore(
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
}
