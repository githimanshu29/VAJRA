# ADR-0013: Dashboard BFF Authentication, RBAC, Tenant Binding & CSRF Model

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/web`

## Context

All 12 Next.js `/api/vajra/*` Route Handlers previously forwarded requests with the shared server-side `VAJRA_API_KEY` without verifying end-user authentication, role, tenant binding, or CSRF protection.

## Decision

Introduce a fail-closed server-side authentication and authorization guard (`apps/web/src/lib/auth.ts`) using Node built-in `crypto.scryptSync`, `crypto.timingSafeEqual`, and HMAC-SHA256 signed `HttpOnly; SameSite=Lax; Secure (prod)` session cookies, plus `/api/auth/{login,logout,me}` and `/login`.

- **Fail closed:** Missing/invalid `DASHBOARD_SESSION_SECRET` (`>= 32` chars) or `DASHBOARD_USERS_JSON` returns `503 dashboard_auth_unconfigured` on every sensitive route.
- **Tenant identity:** Derived exclusively from the authenticated server-side session (`tenantId`); mismatched body/query/header `tenantId` is rejected `403 tenant_mismatch`.
- **CSRF protection:** Every state-changing `POST` checks `Sec-Fetch-Site !== 'cross-site'`, matching `Origin` host, or double-submit `vajra_csrf` cookie + `X-VAJRA-CSRF` header.
- **Server-only credentials:** `VAJRA_API_KEY` and `DASHBOARD_SESSION_SECRET` never enter client components or responses.

## Route-by-Route Auth & Authz Matrix

| Route                                     | Method | Auth                     | Required Permission | Roles                   | CSRF Check   |
| ----------------------------------------- | ------ | ------------------------ | ------------------- | ----------------------- | ------------ |
| `/api/vajra/health`                       | GET    | Public (redacted)        | None                | Any                     | N/A          |
| `/api/auth/login`                         | POST   | Public (rate-limited)    | None                | Any                     | Origin check |
| `/api/auth/logout`                        | POST   | Session (optional clear) | None                | Any                     | Origin/CSRF  |
| `/api/auth/me`                            | GET    | Session                  | Authenticated       | All                     | N/A          |
| `/api/vajra/providers`                    | GET    | Session                  | `providers:read`    | viewer, reviewer, admin | N/A          |
| `/api/vajra/metrics`                      | GET    | Session                  | `metrics:read`      | viewer, reviewer, admin | N/A          |
| `/api/vajra/audit-events`                 | GET    | Session                  | `audit:read`        | viewer, reviewer, admin | N/A          |
| `/api/vajra/ledger/events`                | GET    | Session                  | `ledger:read`       | viewer, reviewer, admin | N/A          |
| `/api/vajra/ledger/verify`                | GET    | Session                  | `ledger:read`       | viewer, reviewer, admin | N/A          |
| `/api/vajra/deletions/[id]`               | GET    | Session                  | `deletions:read`    | viewer, reviewer, admin | N/A          |
| `/api/vajra/approvals/[requestId]`        | GET    | Session                  | `approvals:read`    | reviewer, admin         | N/A          |
| `/api/vajra/approvals/[requestId]/decide` | POST   | Session                  | `approvals:decide`  | reviewer, admin         | Required     |
| `/api/vajra/chat`                         | POST   | Session                  | `chat:write`        | admin                   | Required     |
| `/api/vajra/deletions`                    | POST   | Session                  | `deletions:write`   | admin                   | Required     |
| `/api/vajra/deletions/[id]/retry`         | POST   | Session                  | `deletions:write`   | admin                   | Required     |

## Residual Limitations

- Session revocation and login rate-limit maps are per-instance; multi-instance production requires Redis/shared store or an external OIDC/SSO IdP.
