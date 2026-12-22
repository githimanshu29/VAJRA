import type { ChatCompletionRequest } from '@vajra/shared-types';
import { VajraApiError, type ChatCompletionClientResult, type VajraClient } from './client.js';

export interface MinimalRequestLike {
  headers: Record<string, string | string[] | undefined>;
  vajraResult?: ChatCompletionClientResult | undefined;
}

export interface MinimalResponseLike {
  status(code: number): MinimalResponseLike;
  json(body: unknown): void;
}

export type MinimalNextFn = (err?: unknown) => void;

export interface VajraExpressMiddlewareOptions {
  readonly client: VajraClient;
  readonly buildChatRequest: (req: MinimalRequestLike) => ChatCompletionRequest;
}

/**
 * Drop-in Express 5 middleware that routes chat prompts through VAJRA Sentinel before
 * downstream handlers execute. Fails closed on blocks, pending approvals, or errors.
 */
export function createVajraExpressMiddleware(options: VajraExpressMiddlewareOptions) {
  return async (
    req: MinimalRequestLike,
    res: MinimalResponseLike,
    next: MinimalNextFn,
  ): Promise<void> => {
    const rawTrace = req.headers['traceparent'];
    const traceparent = typeof rawTrace === 'string' ? rawTrace : undefined;
    const rawIdem = req.headers['idempotency-key'];
    const idempotencyKey = typeof rawIdem === 'string' ? rawIdem : undefined;
    const rawApproval = req.headers['x-vajra-approval-token'];
    const approvalToken = typeof rawApproval === 'string' ? rawApproval : undefined;

    try {
      const result = await options.client.chatCompletions(options.buildChatRequest(req), {
        traceparent,
        idempotencyKey,
        approvalToken,
      });
      if (result.kind === 'pending_approval') {
        res.status(202).json(result.pending);
        return;
      }
      req.vajraResult = result;
      next();
    } catch (err) {
      if (err instanceof VajraApiError) {
        res.status(err.statusCode).json({
          error: {
            code: err.code,
            message: err.message,
            requestId: err.requestId,
          },
        });
        return;
      }
      res.status(503).json({
        error: {
          code: 'vajra_unavailable',
          message: 'VAJRA protection gateway is unavailable; request failed closed.',
        },
      });
    }
  };
}
