import type { GatewayQuotas } from '@vajra/database';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import type { ApiErrorResponse } from '@vajra/shared-types';
import { getAuthContext } from './auth.js';

export interface CreateRateLimiterOptions {
  readonly windowMs?: number | undefined;
  readonly maxRequests?: number | undefined;
  readonly getRequestId: (res: Response) => string;
}

function sendRateLimitExceeded(res: Response, requestId: string, code: string): void {
  const errorBody: ApiErrorResponse = {
    error: {
      code,
      type: 'rate_limit_error',
      message: 'Too many requests; please retry later.',
      requestId,
    },
  };
  res.status(429).json(errorBody);
}

/**
 * Pre-auth IP-based limiter protecting unauthenticated endpoints (and Argon2id CPU)
 * from burst floods. Uses express-rate-limit's default IPv6-safe keyGenerator and
 * honors Express `trust proxy` explicitly configured on the app.
 */
export function createApiRateLimiter(options: CreateRateLimiterOptions): RequestHandler {
  return rateLimit({
    windowMs: options.windowMs ?? 60_000,
    limit: options.maxRequests ?? 120,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler(_req: Request, res: Response) {
      sendRateLimitExceeded(res, options.getRequestId(res), 'rate_limit_exceeded');
    },
  });
}

/**
 * Post-auth tenant quota limiter so one tenant cannot exhaust capacity for others
 * sharing an IP/NAT. Per-instance in Phase 1; use a distributed store for multi-replica.
 */
export function createTenantRateLimiter(options: CreateRateLimiterOptions): RequestHandler {
  return rateLimit({
    windowMs: options.windowMs ?? 60_000,
    limit: options.maxRequests ?? 120,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skip: (_req: Request, res: Response) => getAuthContext(res) === undefined,
    keyGenerator: (_req: Request, res: Response) => {
      const auth = getAuthContext(res);
      return auth !== undefined ? `tenant:${auth.tenantId}` : 'tenant:unknown';
    },
    handler(_req: Request, res: Response) {
      sendRateLimitExceeded(res, options.getRequestId(res), 'tenant_rate_limit_exceeded');
    },
  });
}

/**
 * Post-auth API-key quota limiter bounding individual compromised or noisy keys.
 * Per-instance in Phase 1; use a distributed store for multi-replica.
 */
export function createApiKeyRateLimiter(options: CreateRateLimiterOptions): RequestHandler {
  return rateLimit({
    windowMs: options.windowMs ?? 60_000,
    limit: options.maxRequests ?? 60,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skip: (_req: Request, res: Response) => getAuthContext(res) === undefined,
    keyGenerator: (_req: Request, res: Response) => {
      const auth = getAuthContext(res);
      return auth !== undefined ? `key:${auth.apiKeyId}` : 'key:unknown';
    },
    handler(_req: Request, res: Response) {
      sendRateLimitExceeded(res, options.getRequestId(res), 'api_key_rate_limit_exceeded');
    },
  });
}

export interface CreateConcurrencyLimiterOptions {
  readonly maxConcurrent?: number | undefined;
  readonly getRequestId: (res: Response) => string;
}

/**
 * Caps in-flight requests per Sentinel instance and returns 503 fail-closed
 * when saturated. Uses a single-release guard so finish/close never double-decrement.
 */
export function createConcurrencyLimiter(options: CreateConcurrencyLimiterOptions): RequestHandler {
  const maxConcurrent = options.maxConcurrent ?? 64;
  let inFlight = 0;

  return (_req: Request, res: Response, next: NextFunction) => {
    if (inFlight >= maxConcurrent) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'server_overloaded',
          type: 'service_unavailable',
          message: 'Gateway concurrency limit reached; please retry later.',
          requestId: options.getRequestId(res),
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    inFlight += 1;
    let released = false;
    const release = (): void => {
      if (released) {
        return;
      }
      released = true;
      inFlight -= 1;
    };

    res.on('finish', release);
    res.on('close', release);
    next();
  };
}

export function createSharedQuotaLimiter(
  quotas: Pick<GatewayQuotas, 'takeRequest'>,
  getRequestId: (res: Response) => string,
): RequestHandler {
  return async (_req, res, next) => {
    const auth = getAuthContext(res);
    if (!auth) {
      res.status(503).json({
        error: {
          code: 'quota_unavailable',
          type: 'service_unavailable',
          message: 'Verified quota context unavailable.',
          requestId: getRequestId(res),
        },
      } satisfies ApiErrorResponse);
      return;
    }
    try {
      const denied = await quotas.takeRequest(auth.tenantId, auth.apiKeyId);
      if (denied) {
        res.setHeader('retry-after', String(Math.ceil(denied.retryMs / 1000)));
        sendRateLimitExceeded(
          res,
          getRequestId(res),
          denied.scope === 'key' ? 'api_key_rate_limit_exceeded' : 'tenant_rate_limit_exceeded',
        );
        return;
      }
    } catch {
      res.status(503).json({
        error: {
          code: 'quota_unavailable',
          type: 'service_unavailable',
          message: 'Shared request quota unavailable.',
          requestId: getRequestId(res),
        },
      } satisfies ApiErrorResponse);
      return;
    }
    next();
  };
}
