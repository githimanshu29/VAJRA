import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Logger } from 'pino';
import {
  authenticateApiKey,
  extractApiKeyFromHeaders,
  hasRequiredScopes,
  type ApiKeyLookupRepository,
  type VerifiedAuthContext,
  type VerifiedKeyCache,
} from '@vajra/auth';
import type { ApiErrorResponse } from '@vajra/shared-types';

export interface CreateAuthMiddlewareOptions {
  readonly repository: ApiKeyLookupRepository;
  readonly cache?: VerifiedKeyCache | undefined;
  readonly logger: Logger;
  readonly getRequestId: (res: Response) => string;
}

export function getAuthContext(res: Response): VerifiedAuthContext | undefined {
  const value: unknown = res.locals['auth'];
  if (typeof value === 'object' && value !== null && 'tenantId' in value && 'apiKeyId' in value) {
    return value as VerifiedAuthContext;
  }
  return undefined;
}

/**
 * Authenticates incoming `/v1/*` requests using opaque Argon2id-hashed API keys.
 * Returns a single generic 401 message for all credential failures so callers cannot
 * enumerate valid prefixes, revoked keys, or suspended tenants.
 */
export function createApiKeyAuthMiddleware(options: CreateAuthMiddlewareOptions): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction) => {
    const requestId = options.getRequestId(res);
    const extracted = extractApiKeyFromHeaders(req.headers);
    if (!extracted.ok) {
      options.logger.info({ requestId, authReason: extracted.reason }, 'auth_rejected');
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_api_key',
          type: 'authentication_error',
          message: 'Valid API key credentials are required.',
          requestId,
        },
      };
      res.status(401).json(errorBody);
      return;
    }

    let result;
    try {
      result = await authenticateApiKey({
        rawKey: extracted.rawKey,
        repository: options.repository,
        cache: options.cache,
      });
    } catch (err) {
      options.logger.error(
        { requestId, errorName: err instanceof Error ? err.name : 'UnknownError' },
        'auth_lookup_failed_closed',
      );
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'auth_unavailable',
          type: 'service_unavailable',
          message: 'Authentication service is unavailable; request failed closed.',
          requestId,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    if (!result.ok) {
      options.logger.info({ requestId, authReason: result.reason }, 'auth_rejected');
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_api_key',
          type: 'authentication_error',
          message: 'Valid API key credentials are required.',
          requestId,
        },
      };
      res.status(401).json(errorBody);
      return;
    }

    res.locals['auth'] = result.context;
    next();
  };
}

export function createScopeGuard(
  requiredScopes: readonly string[],
  getRequestId: (res: Response) => string,
): RequestHandler {
  return (_req: Request, res: Response, next: NextFunction) => {
    const auth = getAuthContext(res);
    if (auth === undefined) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_api_key',
          type: 'authentication_error',
          message: 'Valid API key credentials are required.',
          requestId: getRequestId(res),
        },
      };
      res.status(401).json(errorBody);
      return;
    }

    if (!hasRequiredScopes(auth.scopes, requiredScopes)) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'insufficient_scope',
          type: 'authorization_error',
          message: 'API key lacks required scope for this endpoint.',
          requestId: getRequestId(res),
        },
      };
      res.status(403).json(errorBody);
      return;
    }

    next();
  };
}
