import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import type { ApiErrorResponse } from '@vajra/shared-types';

export interface CreateRateLimiterOptions {
  readonly windowMs?: number | undefined;
  readonly maxRequests?: number | undefined;
  readonly getRequestId: (res: Response) => string;
}

export function createApiRateLimiter(options: CreateRateLimiterOptions): RequestHandler {
  return rateLimit({
    windowMs: options.windowMs ?? 60_000,
    limit: options.maxRequests ?? 120,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler(_req: Request, res: Response) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'rate_limit_exceeded',
          type: 'rate_limit_error',
          message: 'Too many requests; please retry later.',
          requestId: options.getRequestId(res),
        },
      };
      res.status(429).json(errorBody);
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
