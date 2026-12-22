import {
  auditDashboardEvent,
  clearSessionCookies,
  loadDashboardAuthConfig,
  parseCookies,
  revokeSession,
  SESSION_COOKIE_NAME,
  validateSameOriginCsrf,
  verifySessionToken,
} from '@/lib/auth';
import { jsonNoStore } from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export function POST(req: Request) {
  const csrf = validateSameOriginCsrf(req);
  if (!csrf.ok) return csrf.response;

  const cfg = loadDashboardAuthConfig();
  if (cfg.ok) {
    const cookies = parseCookies(req.headers.get('cookie'));
    const session = verifySessionToken(cookies[SESSION_COOKIE_NAME], cfg.config.sessionSecret);
    if (session !== null) {
      revokeSession(session);
      auditDashboardEvent({
        action: 'logout',
        outcome: 'allow',
        path: '/api/auth/logout',
        userId: session.sub,
        tenantId: session.tenantId,
        role: session.role,
      });
    }
  }

  const res = jsonNoStore({ ok: true }, 200);
  clearSessionCookies(res, cfg.ok ? cfg.config.secureCookies : false);
  return res;
}
