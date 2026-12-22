import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { z } from 'zod';

export const SESSION_COOKIE_NAME = 'vajra_session';
export const CSRF_COOKIE_NAME = 'vajra_csrf';
export const CSRF_HEADER_NAME = 'x-vajra-csrf';

export const dashboardRoleSchema = z.enum(['viewer', 'reviewer', 'admin']);
export type DashboardRole = z.infer<typeof dashboardRoleSchema>;

export type DashboardPermission =
  | 'providers:read'
  | 'metrics:read'
  | 'audit:read'
  | 'ledger:read'
  | 'deletions:read'
  | 'approvals:read'
  | 'approvals:decide'
  | 'chat:write'
  | 'deletions:write';

const ROLE_PERMISSIONS: Readonly<Record<DashboardRole, ReadonlySet<DashboardPermission>>> = {
  viewer: new Set([
    'providers:read',
    'metrics:read',
    'audit:read',
    'ledger:read',
    'deletions:read',
  ]),
  reviewer: new Set([
    'providers:read',
    'metrics:read',
    'audit:read',
    'ledger:read',
    'deletions:read',
    'approvals:read',
    'approvals:decide',
  ]),
  admin: new Set([
    'providers:read',
    'metrics:read',
    'audit:read',
    'ledger:read',
    'deletions:read',
    'approvals:read',
    'approvals:decide',
    'chat:write',
    'deletions:write',
  ]),
};

const dashboardUserSchema = z.strictObject({
  id: z.uuid(),
  email: z.email().transform((s) => s.toLowerCase()),
  // Canonical `scrypt:<saltHex>:<hashHex>` avoids Next.js dotenv-expand stripping `$...` vars.
  // Legacy `scrypt$<saltHex>$<hashHex>` remains accepted for non-dotenv env providers.
  passwordHash: z.string().regex(/^scrypt[:$][a-f0-9]{32,}[:$][a-f0-9]{64,128}$/),
  tenantId: z.uuid(),
  role: dashboardRoleSchema,
});
export type DashboardUser = z.infer<typeof dashboardUserSchema>;

const sessionClaimsSchema = z.strictObject({
  jti: z.uuid(),
  sub: z.uuid(),
  email: z.email(),
  tenantId: z.uuid(),
  role: dashboardRoleSchema,
  iat: z.number().int().min(0),
  exp: z.number().int().min(0),
});
export type DashboardSession = z.infer<typeof sessionClaimsSchema>;

const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, max-age=0',
  'X-Content-Type-Options': 'nosniff',
} as const;

// Per-instance revocation list & login rate limiter (swap for shared Redis in multi-instance prod).
const revokedSessions = new Map<string, number>();
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 10;

function authError(status: number, code: string, message: string): NextResponse {
  return NextResponse.json(
    { error: { code, message, requestId: null } },
    { status, headers: NO_STORE_HEADERS },
  );
}

export function auditDashboardEvent(event: {
  readonly action: string;
  readonly outcome: 'allow' | 'deny' | 'error';
  readonly path: string;
  readonly userId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly role?: DashboardRole | undefined;
  readonly reason?: string | undefined;
}): void {
  process.stdout.write(
    `${JSON.stringify({
      service: 'vajra-web-bff',
      ts: new Date().toISOString(),
      ...event,
    })}\n`,
  );
}

interface DashboardAuthConfig {
  readonly sessionSecret: string;
  readonly users: readonly DashboardUser[];
  readonly ttlSeconds: number;
  readonly secureCookies: boolean;
}

export function loadDashboardAuthConfig(
  rawEnv: Record<string, string | undefined> = process.env,
): { ok: true; config: DashboardAuthConfig } | { ok: false; reason: string } {
  const secret = rawEnv['DASHBOARD_SESSION_SECRET']?.trim();
  if (!secret || secret.length < 32) {
    return {
      ok: false,
      reason: 'DASHBOARD_SESSION_SECRET (>= 32 chars) is required for dashboard authentication.',
    };
  }
  const usersRaw = rawEnv['DASHBOARD_USERS_JSON']?.trim();
  if (!usersRaw) {
    return {
      ok: false,
      reason: 'DASHBOARD_USERS_JSON is required for dashboard authentication.',
    };
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(usersRaw);
  } catch {
    return { ok: false, reason: 'DASHBOARD_USERS_JSON is not valid JSON.' };
  }
  const parsedUsers = z.array(dashboardUserSchema).min(1).safeParse(parsedJson);
  if (!parsedUsers.success) {
    return { ok: false, reason: 'DASHBOARD_USERS_JSON failed schema validation.' };
  }
  const rawTtl = Number(rawEnv['DASHBOARD_SESSION_TTL_SECONDS'] ?? '3600');
  const ttlSeconds = Number.isFinite(rawTtl)
    ? Math.max(300, Math.min(86_400, Math.trunc(rawTtl)))
    : 3600;
  return {
    ok: true,
    config: {
      sessionSecret: secret,
      users: parsedUsers.data,
      ttlSeconds,
      secureCookies: rawEnv['NODE_ENV'] === 'production',
    },
  };
}

export function hashDashboardPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, Buffer.from(salt, 'hex'), 32).toString('hex');
  return `scrypt:${salt}:${hash}`;
}

export function verifyDashboardPassword(password: string, storedHash: string): boolean {
  const match = /^scrypt([:$])([a-f0-9]{32,})\1([a-f0-9]{64,128})$/.exec(storedHash);
  if (match === null) return false;
  const saltHex = match[2];
  const expectedHex = match[3];
  if (!saltHex || !expectedHex) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function signTokenPayload(payloadB64: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(payloadB64, 'utf8').digest('base64url');
}

export function mintSessionToken(
  user: DashboardUser,
  secret: string,
  ttlSeconds: number,
  nowSec: number = Math.floor(Date.now() / 1000),
): { token: string; session: DashboardSession } {
  const session: DashboardSession = {
    jti: crypto.randomUUID(),
    sub: user.id,
    email: user.email,
    tenantId: user.tenantId,
    role: user.role,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const payloadB64 = Buffer.from(JSON.stringify(session), 'utf8').toString('base64url');
  const sig = signTokenPayload(payloadB64, secret);
  return { token: `${payloadB64}.${sig}`, session };
}

function pruneRevoked(nowSec: number): void {
  for (const [jti, exp] of revokedSessions.entries()) {
    if (exp <= nowSec) revokedSessions.delete(jti);
  }
}

export function revokeSession(session: DashboardSession): void {
  pruneRevoked(Math.floor(Date.now() / 1000));
  revokedSessions.set(session.jti, session.exp);
}

export function resetAuthStateForTests(): void {
  revokedSessions.clear();
  loginAttempts.clear();
}

export function parseCookies(headerValue: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headerValue) return out;
  for (const part of headerValue.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key.length > 0) out[key] = decodeURIComponent(value);
  }
  return out;
}

export function verifySessionToken(
  token: string | undefined,
  secret: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): DashboardSession | null {
  if (!token) return null;
  const dot = token.indexOf('.');
  if (dot <= 0 || dot !== token.lastIndexOf('.')) return null;
  const payloadB64 = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!payloadB64 || !sig) return null;
  const expectedSig = signTokenPayload(payloadB64, secret);
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  let raw: unknown;
  try {
    raw = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  const parsed = sessionClaimsSchema.safeParse(raw);
  if (!parsed.success) return null;
  if (parsed.data.exp <= nowSec || parsed.data.iat > nowSec + 30) return null;
  pruneRevoked(nowSec);
  if (revokedSessions.has(parsed.data.jti)) return null;
  return parsed.data;
}

export function checkLoginRateLimit(clientKey: string, nowMs: number = Date.now()): boolean {
  const existing = loginAttempts.get(clientKey);
  if (!existing || existing.resetAt <= nowMs) {
    loginAttempts.set(clientKey, { count: 1, resetAt: nowMs + LOGIN_WINDOW_MS });
    return true;
  }
  if (existing.count >= LOGIN_MAX_ATTEMPTS) {
    return false;
  }
  existing.count += 1;
  return true;
}

export function hasPermission(role: DashboardRole, permission: DashboardPermission): boolean {
  return ROLE_PERMISSIONS[role].has(permission);
}

export function validateSameOriginCsrf(
  req: Request,
): { ok: true } | { ok: false; response: NextResponse } {
  const path = new URL(req.url).pathname;
  const secFetchSite = req.headers.get('sec-fetch-site');
  if (secFetchSite === 'cross-site') {
    auditDashboardEvent({
      action: 'csrf_check',
      outcome: 'deny',
      path,
      reason: 'sec_fetch_site_cross_site',
    });
    return {
      ok: false,
      response: authError(403, 'csrf_origin_rejected', 'Cross-site request rejected.'),
    };
  }

  const origin = req.headers.get('origin');
  const reqHost = req.headers.get('host') ?? new URL(req.url).host;
  if (origin !== null) {
    let originHost: string;
    try {
      originHost = new URL(origin).host;
    } catch {
      return {
        ok: false,
        response: authError(403, 'csrf_origin_rejected', 'Invalid Origin header.'),
      };
    }
    if (originHost !== reqHost) {
      auditDashboardEvent({
        action: 'csrf_check',
        outcome: 'deny',
        path,
        reason: 'origin_host_mismatch',
      });
      return {
        ok: false,
        response: authError(403, 'csrf_origin_rejected', 'Origin does not match request host.'),
      };
    }
    return { ok: true };
  }

  // Require matching double-submit CSRF cookie+header when Origin header is absent on POST.
  const cookies = parseCookies(req.headers.get('cookie'));
  const cookieCsrf = cookies[CSRF_COOKIE_NAME];
  const headerCsrf = req.headers.get(CSRF_HEADER_NAME);
  if (!cookieCsrf || !headerCsrf || cookieCsrf !== headerCsrf) {
    auditDashboardEvent({
      action: 'csrf_check',
      outcome: 'deny',
      path,
      reason: 'missing_origin_and_csrf_token',
    });
    return {
      ok: false,
      response: authError(
        403,
        'csrf_origin_rejected',
        'Same-origin header or matching X-VAJRA-CSRF token is required.',
      ),
    };
  }
  return { ok: true };
}

export function extractUntrustedTenantId(req: Request, body?: unknown): string | undefined {
  const queryTenant = new URL(req.url).searchParams.get('tenantId')?.trim();
  if (queryTenant) return queryTenant;
  const headerTenant = req.headers.get('x-tenant-id')?.trim();
  if (headerTenant) return headerTenant;
  if (typeof body === 'object' && body !== null && 'tenantId' in body) {
    const val = (body as Record<string, unknown>)['tenantId'];
    if (typeof val === 'string' && val.trim().length > 0) return val.trim();
  }
  return undefined;
}

export interface AuthorizeResultOk {
  readonly ok: true;
  readonly session: DashboardSession;
}
export interface AuthorizeResultFail {
  readonly ok: false;
  readonly response: NextResponse;
}

/**
 * Authorizes a sensitive Next.js BFF Route Handler:
 * 1. Fails closed (`503`) if dashboard auth env vars are missing/invalid.
 * 2. Authenticates signed `HttpOnly` session cookie (never trusting body/query tenantId).
 * 3. Rejects revoked/expired/tampered sessions (`401`).
 * 4. Enforces same-origin / CSRF check on `POST` routes (`403`).
 * 5. Enforces RBAC role permission (`403`).
 * 6. Rejects any attempt to supply a conflicting `tenantId` (`403`).
 */
export function authorizeBffRequest(
  req: Request,
  options: {
    readonly permission: DashboardPermission;
    readonly requireCsrf?: boolean | undefined;
    readonly body?: unknown;
    readonly rawEnv?: Record<string, string | undefined>;
  },
): AuthorizeResultOk | AuthorizeResultFail {
  const path = new URL(req.url).pathname;
  const cfg = loadDashboardAuthConfig(options.rawEnv);
  if (!cfg.ok) {
    auditDashboardEvent({
      action: 'bff_auth',
      outcome: 'error',
      path,
      reason: 'dashboard_auth_unconfigured',
    });
    return {
      ok: false,
      response: authError(503, 'dashboard_auth_unconfigured', cfg.reason),
    };
  }

  const cookies = parseCookies(req.headers.get('cookie'));
  const session = verifySessionToken(cookies[SESSION_COOKIE_NAME], cfg.config.sessionSecret);
  if (session === null) {
    auditDashboardEvent({
      action: 'bff_auth',
      outcome: 'deny',
      path,
      reason: 'unauthenticated_or_expired',
    });
    return {
      ok: false,
      response: authError(401, 'unauthenticated', 'Valid dashboard session is required.'),
    };
  }

  if (options.requireCsrf === true || req.method === 'POST') {
    const csrf = validateSameOriginCsrf(req);
    if (!csrf.ok) return csrf;
  }

  if (!hasPermission(session.role, options.permission)) {
    auditDashboardEvent({
      action: 'bff_rbac',
      outcome: 'deny',
      path,
      userId: session.sub,
      tenantId: session.tenantId,
      role: session.role,
      reason: `missing_${options.permission}`,
    });
    return {
      ok: false,
      response: authError(
        403,
        'forbidden',
        `Role "${session.role}" lacks required permission "${options.permission}".`,
      ),
    };
  }

  const requestedTenant = extractUntrustedTenantId(req, options.body);
  if (requestedTenant !== undefined && requestedTenant !== session.tenantId) {
    auditDashboardEvent({
      action: 'bff_tenant_check',
      outcome: 'deny',
      path,
      userId: session.sub,
      tenantId: session.tenantId,
      role: session.role,
      reason: 'cross_tenant_mismatch',
    });
    return {
      ok: false,
      response: authError(
        403,
        'tenant_mismatch',
        'Requested tenant does not match authenticated session tenant.',
      ),
    };
  }

  return { ok: true, session };
}

export function attachSessionCookies(
  response: NextResponse,
  token: string,
  ttlSeconds: number,
  secure: boolean,
): string {
  const csrfToken = crypto.randomBytes(24).toString('base64url');
  response.cookies.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: ttlSeconds,
  });
  response.cookies.set(CSRF_COOKIE_NAME, csrfToken, {
    httpOnly: false,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: ttlSeconds,
  });
  return csrfToken;
}

export function clearSessionCookies(response: NextResponse, secure: boolean): void {
  response.cookies.set(SESSION_COOKIE_NAME, '', {
    httpOnly: true,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: 0,
  });
  response.cookies.set(CSRF_COOKIE_NAME, '', {
    httpOnly: false,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: 0,
  });
}
