import crypto from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  authorizeBffRequest,
  checkLoginRateLimit,
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  hashDashboardPassword,
  mintSessionToken,
  resetAuthStateForTests,
  revokeSession,
  SESSION_COOKIE_NAME,
  verifyDashboardPassword,
  type DashboardUser,
} from '@/lib/auth';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SECRET = crypto.randomBytes(32).toString('base64url');

const VIEWER: DashboardUser = {
  id: 'aaaa1111-1111-4111-8111-111111111111',
  email: 'viewer@vajra.test',
  passwordHash: hashDashboardPassword('synthetic-viewer-pw'),
  tenantId: TENANT_A,
  role: 'viewer',
};
const REVIEWER: DashboardUser = {
  id: 'aaaa2222-2222-4222-8222-222222222222',
  email: 'reviewer@vajra.test',
  passwordHash: hashDashboardPassword('synthetic-reviewer-pw'),
  tenantId: TENANT_A,
  role: 'reviewer',
};
const ADMIN: DashboardUser = {
  id: 'aaaa3333-3333-4333-8333-333333333333',
  email: 'admin@vajra.test',
  passwordHash: hashDashboardPassword('synthetic-admin-pw'),
  tenantId: TENANT_A,
  role: 'admin',
};

function makeEnv(): Record<string, string> {
  return {
    NODE_ENV: 'test',
    DASHBOARD_SESSION_SECRET: SECRET,
    DASHBOARD_USERS_JSON: JSON.stringify([VIEWER, REVIEWER, ADMIN]),
  };
}

describe('Dashboard BFF authentication, RBAC, tenant binding, and CSRF controls', () => {
  beforeEach(() => {
    resetAuthStateForTests();
  });
  afterEach(() => {
    resetAuthStateForTests();
  });

  it('fails closed 503 when dashboard auth secrets/users are unconfigured', () => {
    const req = new Request('http://127.0.0.1:3001/api/vajra/providers');
    const res = authorizeBffRequest(req, { permission: 'providers:read', rawEnv: {} });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.response.status).toBe(503);
  });

  it('emits dotenv-expand-safe scrypt: hashes while staying compatible with legacy scrypt$ hashes', () => {
    const hashed = hashDashboardPassword('synthetic-pw-check');
    expect(hashed).toMatch(/^scrypt:[a-f0-9]{32}:[a-f0-9]{64}$/);
    expect(verifyDashboardPassword('synthetic-pw-check', hashed)).toBe(true);
    expect(verifyDashboardPassword('wrong-pw', hashed)).toBe(false);

    const legacy = hashed.replace(/:/g, '$');
    expect(verifyDashboardPassword('synthetic-pw-check', legacy)).toBe(true);
    expect(verifyDashboardPassword('wrong-pw', legacy)).toBe(false);
    // Reject mixed delimiters.
    const mixed = hashed.replace(':', '$');
    expect(verifyDashboardPassword('synthetic-pw-check', mixed)).toBe(false);
  });

  it('rejects unauthenticated, tampered, expired, and revoked sessions with 401', () => {
    const rawEnv = makeEnv();
    const unauth = authorizeBffRequest(new Request('http://127.0.0.1:3001/api/vajra/providers'), {
      permission: 'providers:read',
      rawEnv,
    });
    expect(unauth.ok).toBe(false);
    if (!unauth.ok) expect(unauth.response.status).toBe(401);

    const { token, session } = mintSessionToken(ADMIN, SECRET, 300);
    const tampered = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/providers', {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}x` },
      }),
      { permission: 'providers:read', rawEnv },
    );
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.response.status).toBe(401);

    const expired = mintSessionToken(ADMIN, SECRET, 1, Math.floor(Date.now() / 1000) - 60);
    const expRes = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/providers', {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${expired.token}` },
      }),
      { permission: 'providers:read', rawEnv },
    );
    expect(expRes.ok).toBe(false);
    if (!expRes.ok) expect(expRes.response.status).toBe(401);

    revokeSession(session);
    const revRes = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/providers', {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}` },
      }),
      { permission: 'providers:read', rawEnv },
    );
    expect(revRes.ok).toBe(false);
    if (!revRes.ok) expect(revRes.response.status).toBe(401);
  });

  it('enforces RBAC (no vertical escalation) and rejects cross-tenant identifiers', () => {
    const rawEnv = makeEnv();
    const viewerTok = mintSessionToken(VIEWER, SECRET, 300).token;
    const reviewerTok = mintSessionToken(REVIEWER, SECRET, 300).token;
    const adminTok = mintSessionToken(ADMIN, SECRET, 300).token;

    // Viewer can read ledger/providers, cannot decide approvals or create deletions.
    expect(
      authorizeBffRequest(
        new Request('http://127.0.0.1:3001/api/vajra/ledger/verify', {
          headers: { cookie: `${SESSION_COOKIE_NAME}=${viewerTok}` },
        }),
        { permission: 'ledger:read', rawEnv },
      ).ok,
    ).toBe(true);
    const viewerDecide = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/approvals/1/decide', {
        method: 'POST',
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${viewerTok}`,
          origin: 'http://127.0.0.1:3001',
          host: '127.0.0.1:3001',
        },
      }),
      { permission: 'approvals:decide', requireCsrf: true, rawEnv },
    );
    expect(viewerDecide.ok).toBe(false);
    if (!viewerDecide.ok) expect(viewerDecide.response.status).toBe(403);

    // Reviewer can decide approvals, cannot trigger deletions or chat desk.
    expect(
      authorizeBffRequest(
        new Request('http://127.0.0.1:3001/api/vajra/approvals/1/decide', {
          method: 'POST',
          headers: {
            cookie: `${SESSION_COOKIE_NAME}=${reviewerTok}`,
            origin: 'http://127.0.0.1:3001',
            host: '127.0.0.1:3001',
          },
        }),
        { permission: 'approvals:decide', requireCsrf: true, rawEnv },
      ).ok,
    ).toBe(true);
    const revDelete = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/deletions', {
        method: 'POST',
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${reviewerTok}`,
          origin: 'http://127.0.0.1:3001',
          host: '127.0.0.1:3001',
        },
      }),
      { permission: 'deletions:write', requireCsrf: true, rawEnv },
    );
    expect(revDelete.ok).toBe(false);
    if (!revDelete.ok) expect(revDelete.response.status).toBe(403);

    // Cross-tenant query/header/body mismatch denied 403.
    const crossQuery = authorizeBffRequest(
      new Request(`http://127.0.0.1:3001/api/vajra/audit-events?tenantId=${TENANT_B}`, {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${adminTok}` },
      }),
      { permission: 'audit:read', rawEnv },
    );
    expect(crossQuery.ok).toBe(false);
    if (!crossQuery.ok) expect(crossQuery.response.status).toBe(403);

    const crossBody = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/deletions', {
        method: 'POST',
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${adminTok}`,
          origin: 'http://127.0.0.1:3001',
          host: '127.0.0.1:3001',
        },
      }),
      { permission: 'deletions:write', requireCsrf: true, body: { tenantId: TENANT_B }, rawEnv },
    );
    expect(crossBody.ok).toBe(false);
    if (!crossBody.ok) expect(crossBody.response.status).toBe(403);
  });

  it('rejects cross-origin/missing CSRF on POST and rate-limits login attempts', () => {
    const rawEnv = makeEnv();
    const adminTok = mintSessionToken(ADMIN, SECRET, 300).token;

    const badOrigin = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/chat', {
        method: 'POST',
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${adminTok}`,
          origin: 'https://evil.example',
          host: '127.0.0.1:3001',
        },
      }),
      { permission: 'chat:write', requireCsrf: true, rawEnv },
    );
    expect(badOrigin.ok).toBe(false);
    if (!badOrigin.ok) expect(badOrigin.response.status).toBe(403);

    const noOriginNoCsrf = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/chat', {
        method: 'POST',
        headers: { cookie: `${SESSION_COOKIE_NAME}=${adminTok}` },
      }),
      { permission: 'chat:write', requireCsrf: true, rawEnv },
    );
    expect(noOriginNoCsrf.ok).toBe(false);

    const withDoubleSubmit = authorizeBffRequest(
      new Request('http://127.0.0.1:3001/api/vajra/chat', {
        method: 'POST',
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${adminTok}; ${CSRF_COOKIE_NAME}=tok123`,
          [CSRF_HEADER_NAME]: 'tok123',
        },
      }),
      { permission: 'chat:write', requireCsrf: true, rawEnv },
    );
    expect(withDoubleSubmit.ok).toBe(true);

    for (let i = 0; i < 10; i += 1) {
      expect(checkLoginRateLimit('127.0.0.9')).toBe(true);
    }
    expect(checkLoginRateLimit('127.0.0.9')).toBe(false);
  });

  it('guards every sensitive /api/vajra route and never references VAJRA_API_KEY in client components', () => {
    const apiRoot = path.resolve(import.meta.dirname, '../src/app/api/vajra');
    const walk = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
      });
    for (const file of walk(apiRoot)) {
      const content = readFileSync(file, 'utf8');
      if (file.endsWith(path.join('health', 'route.ts'))) {
        expect(content).toContain("baseUrl: 'redacted'");
      } else {
        expect(content, file).toContain('authorizeBffRequest');
      }
    }

    const componentsRoot = path.resolve(import.meta.dirname, '../src/components');
    for (const file of walk(componentsRoot)) {
      const content = readFileSync(file, 'utf8');
      expect(content, file).not.toContain('VAJRA_API_KEY');
      expect(content, file).not.toContain('DASHBOARD_SESSION_SECRET');
    }
  });
});
