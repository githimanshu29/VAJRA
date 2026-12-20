import crypto from 'node:crypto';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import {
  chatCompletionRequestSchema,
  chatCompletionResponseSchema,
  formatSafeZodIssues,
  policyDecisionSchema,
  type ApiErrorResponse,
  type HealthLiveResponse,
  type HealthReadyResponse,
  type LlmProvider,
  type PendingApprovalResponse,
} from '@vajra/shared-types';
import { phase0PolicyEngine, type PolicyEngine } from '@vajra/warden';

export const SERVICE_NAME = 'vajra-sentinel';
export const SERVICE_VERSION = '0.1.0';

const SAFE_REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

export type ReadinessCheck = () => Promise<boolean> | boolean;

export interface CreateAppOptions {
  readonly logger: Logger;
  readonly provider?: LlmProvider | undefined;
  readonly policyEngine?: PolicyEngine | undefined;
  readonly bodyLimit?: string | undefined;
  readonly readinessChecks?: Readonly<Record<string, ReadinessCheck>> | undefined;
}

/**
 * Default fail-closed provider used when no external LLM adapter is wired.
 * Prevents unintended outbound egress during Phase 0.
 */
export function createUnconfiguredProvider(): LlmProvider {
  return {
    providerId: 'unconfigured',
    complete(): Promise<never> {
      return Promise.reject(new Error('No LLM provider adapter is configured.'));
    },
  };
}

function resolveRequestId(rawHeader: string | undefined): string {
  if (rawHeader !== undefined && SAFE_REQUEST_ID_PATTERN.test(rawHeader)) {
    return rawHeader;
  }
  return crypto.randomUUID();
}

function getRequestId(res: Response): string {
  const value: unknown = res.locals['requestId'];
  return typeof value === 'string' ? value : crypto.randomUUID();
}

function isMalformedJsonError(err: unknown): boolean {
  return err instanceof SyntaxError && 'status' in err && err.status === 400;
}

export function createApp(options: CreateAppOptions): Express {
  const app = express();
  const logger = options.logger;
  const provider = options.provider ?? createUnconfiguredProvider();
  const policyEngine = options.policyEngine ?? phase0PolicyEngine;
  const bodyLimit = options.bodyLimit ?? '100kb';
  const readinessChecks = options.readinessChecks ?? {};

  app.disable('x-powered-by');
  app.use(helmet());

  // Attach sanitized request ID and emit privacy-safe completion logs only.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const requestId = resolveRequestId(req.header('x-request-id'));
    res.locals['requestId'] = requestId;
    res.setHeader('x-request-id', requestId);

    const startedAt = process.hrtime.bigint();
    res.on('finish', () => {
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      logger.info(
        {
          requestId,
          method: req.method,
          path: req.path,
          statusCode: res.statusCode,
          durationMs: Math.round(durationMs * 100) / 100,
        },
        'http_request_completed',
      );
    });

    next();
  });

  app.use(express.json({ limit: bodyLimit, strict: true }));

  app.get('/health/live', (_req: Request, res: Response) => {
    const body: HealthLiveResponse = {
      status: 'live',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      timestamp: new Date().toISOString(),
    };
    res.status(200).json(body);
  });

  app.get('/health/ready', async (_req: Request, res: Response) => {
    const checks: Record<string, { status: 'ok' | 'error' }> = {};
    let allReady = true;

    for (const [name, check] of Object.entries(readinessChecks)) {
      try {
        const ok = await check();
        checks[name] = { status: ok ? 'ok' : 'error' };
        if (!ok) {
          allReady = false;
        }
      } catch {
        checks[name] = { status: 'error' };
        allReady = false;
      }
    }

    const body: HealthReadyResponse = {
      status: allReady ? 'ready' : 'not_ready',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      timestamp: new Date().toISOString(),
      checks,
    };
    res.status(allReady ? 200 : 503).json(body);
  });

  app.post('/v1/chat/completions', async (req: Request, res: Response) => {
    const requestId = getRequestId(res);
    const parsedRequest = chatCompletionRequestSchema.safeParse(req.body);

    if (!parsedRequest.success) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_request',
          type: 'invalid_request_error',
          message: 'Request body failed schema validation.',
          requestId,
          issues: formatSafeZodIssues(parsedRequest.error),
        },
      };
      res.status(400).json(errorBody);
      return;
    }

    // Deterministic Warden gate — fail closed on exception or invalid decision schema.
    let decisionResult: ReturnType<typeof policyDecisionSchema.safeParse>;
    try {
      decisionResult = policyDecisionSchema.safeParse(policyEngine.evaluate(parsedRequest.data));
    } catch (err) {
      logger.error(
        {
          requestId,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'warden_evaluation_failed_closed',
      );
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'policy_engine_unavailable',
          type: 'service_unavailable',
          message: 'Policy evaluation failed; request was blocked fail-closed.',
          requestId,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    if (!decisionResult.success) {
      logger.error({ requestId }, 'warden_invalid_decision_failed_closed');
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_policy_decision',
          type: 'service_unavailable',
          message: 'Policy engine returned an invalid decision; request was blocked fail-closed.',
          requestId,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    const decision = decisionResult.data;
    res.setHeader('x-vajra-decision-id', decision.decisionId);

    logger.info(
      {
        requestId,
        decisionId: decision.decisionId,
        decision: decision.decision,
        route: decision.route,
        policyVersion: decision.policyVersion,
        reasonCode: decision.reasonCode,
        ruleIds: decision.ruleIds,
      },
      'warden_decision_recorded',
    );

    if (decision.decision === 'BLOCK') {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'policy_blocked',
          type: 'policy_violation',
          message: 'Request blocked by deterministic policy engine.',
          requestId,
          decisionId: decision.decisionId,
          ruleIds: decision.ruleIds,
        },
      };
      res.status(403).json(errorBody);
      return;
    }

    if (decision.decision === 'REQUIRE_HUMAN_APPROVAL') {
      const body: PendingApprovalResponse = {
        status: 'pending_approval',
        requestId,
        decisionId: decision.decisionId,
        ruleIds: decision.ruleIds,
        message: 'Request requires human approval before provider egress.',
      };
      res.status(202).json(body);
      return;
    }

    // Vault redaction is implemented in Phase 2. Fail closed rather than sending unredacted data.
    if (decision.decision === 'ALLOW_REDACTED') {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'redaction_unavailable',
          type: 'service_unavailable',
          message: 'Redaction transformer is not configured; request was blocked fail-closed.',
          requestId,
          decisionId: decision.decisionId,
          ruleIds: decision.ruleIds,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    try {
      const rawProviderResponse = await provider.complete({
        requestId,
        decisionId: decision.decisionId,
        endpoint: '/v1/chat/completions',
        payload: parsedRequest.data,
      });

      const validatedResponse = chatCompletionResponseSchema.safeParse(rawProviderResponse);
      if (!validatedResponse.success) {
        logger.error(
          { requestId, decisionId: decision.decisionId, providerId: provider.providerId },
          'provider_invalid_response',
        );
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'invalid_provider_response',
            type: 'service_unavailable',
            message: 'Downstream provider returned an invalid response payload.',
            requestId,
            decisionId: decision.decisionId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }

      res.status(200).json(validatedResponse.data);
    } catch (err) {
      logger.error(
        {
          requestId,
          decisionId: decision.decisionId,
          providerId: provider.providerId,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'provider_call_failed',
      );
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'provider_unavailable',
          type: 'service_unavailable',
          message: 'Downstream LLM provider is unavailable.',
          requestId,
          decisionId: decision.decisionId,
        },
      };
      res.status(503).json(errorBody);
    }
  });

  app.use((_req: Request, res: Response) => {
    const errorBody: ApiErrorResponse = {
      error: {
        code: 'not_found',
        type: 'not_found',
        message: 'Route not found.',
        requestId: getRequestId(res),
      },
    };
    res.status(404).json(errorBody);
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const requestId = getRequestId(res);
    if (isMalformedJsonError(err)) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'malformed_json',
          type: 'invalid_request_error',
          message: 'Request body is not valid JSON.',
          requestId,
        },
      };
      res.status(400).json(errorBody);
      return;
    }

    logger.error(
      {
        requestId,
        errorName: err instanceof Error ? err.name : 'UnknownError',
      },
      'unhandled_api_error',
    );
    const errorBody: ApiErrorResponse = {
      error: {
        code: 'internal_error',
        type: 'internal_error',
        message: 'An unexpected internal error occurred.',
        requestId,
      },
    };
    res.status(500).json(errorBody);
  });

  return app;
}
