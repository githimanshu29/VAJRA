import {
  apiErrorResponseSchema,
  auditEventsQuerySchema,
  chatCompletionResponseSchema,
  createDeletionRequestSchema,
  deletionJobRecordSchema,
  deletionRequestAcceptedResponseSchema,
  idempotentReplayResponseSchema,
  ledgerEventsQuerySchema,
  ledgerVerifyResponseSchema,
  paginatedAuditEventsResponseSchema,
  paginatedLedgerEventsResponseSchema,
  pendingApprovalResponseSchema,
  processingRequestRecordSchema,
  providersListResponseSchema,
  securityDecisionRecordSchema,
  type ChatCompletionRequest,
  type ChatCompletionResponse,
  type CreateDeletionRequest,
  type DeletionJobRecord,
  type DeletionRequestAcceptedResponse,
  type IdempotentReplayResponse,
  type LedgerVerifyResponse,
  type PaginatedAuditEventsResponse,
  type PaginatedLedgerEventsResponse,
  type PendingApprovalResponse,
  type ProcessingRequestRecord,
  type ProvidersListResponse,
  type SecurityDecisionRecord,
} from '@vajra/shared-types';
import type { z } from 'zod';

export class VajraApiError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly requestId: string | null;

  constructor(statusCode: number, code: string, message: string, requestId: string | null) {
    super(message);
    this.name = 'VajraApiError';
    this.statusCode = statusCode;
    this.code = code;
    this.requestId = requestId;
  }
}

export interface VajraClientOptions {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly timeoutMs?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}

export interface ChatCallOptions {
  readonly idempotencyKey?: string | undefined;
  readonly approvalToken?: string | undefined;
  readonly traceparent?: string | undefined;
}

export type ChatCompletionClientResult =
  | { readonly kind: 'completed'; readonly response: ChatCompletionResponse }
  | { readonly kind: 'pending_approval'; readonly pending: PendingApprovalResponse }
  | { readonly kind: 'idempotent_replay'; readonly replay: IdempotentReplayResponse };

export interface VajraClient {
  chatCompletions(
    request: ChatCompletionRequest,
    options?: ChatCallOptions,
  ): Promise<ChatCompletionClientResult>;
  listProviders(): Promise<ProvidersListResponse>;
  getRequest(id: string): Promise<ProcessingRequestRecord>;
  getDecision(id: string): Promise<SecurityDecisionRecord>;
  listAuditEvents(query?: {
    limit?: number;
    cursor?: string;
  }): Promise<PaginatedAuditEventsResponse>;
  listLedgerEvents(query?: {
    limit?: number;
    afterSeq?: number;
  }): Promise<PaginatedLedgerEventsResponse>;
  verifyLedger(): Promise<LedgerVerifyResponse>;
  createDeletionRequest(
    input: CreateDeletionRequest,
    options?: { traceparent?: string },
  ): Promise<DeletionRequestAcceptedResponse>;
  getDeletionRequest(id: string): Promise<DeletionJobRecord>;
  retryDeletionRequest(id: string): Promise<DeletionJobRecord>;
}

/**
 * Type-safe public SDK client for the VAJRA Sentinel API.
 * Validates all responses with Zod and never logs API keys or prompt payloads.
 */
export function createVajraClient(options: VajraClientOptions): VajraClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 15_000;

  async function doRequest(
    path: string,
    init: { method: string; body?: unknown; headers?: Record<string, string | undefined> },
  ): Promise<{ status: number; json: unknown }> {
    const headers: Record<string, string> = {
      authorization: `Bearer ${options.apiKey}`,
    };
    if (init.body !== undefined) {
      headers['content-type'] = 'application/json';
    }
    if (init.headers !== undefined) {
      for (const [k, v] of Object.entries(init.headers)) {
        if (v !== undefined) headers[k] = v;
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, timeoutMs);
    let response: Response;
    try {
      response = await fetchFn(`${baseUrl}${path}`, {
        method: init.method,
        headers,
        ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    const json: unknown = await response.json();
    if (response.status >= 400) {
      const parsedErr = apiErrorResponseSchema.safeParse(json);
      if (parsedErr.success) {
        throw new VajraApiError(
          response.status,
          parsedErr.data.error.code,
          parsedErr.data.error.message,
          parsedErr.data.error.requestId,
        );
      }
      throw new VajraApiError(
        response.status,
        'http_error',
        `VAJRA request failed with HTTP ${String(response.status)}.`,
        null,
      );
    }
    return { status: response.status, json };
  }

  function parseOrThrow<T>(schema: z.ZodType<T>, raw: unknown, status: number): T {
    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      throw new VajraApiError(
        status,
        'invalid_sdk_response',
        'VAJRA API response failed SDK schema validation.',
        null,
      );
    }
    return parsed.data;
  }

  return {
    async chatCompletions(req, callOpts) {
      const { status, json } = await doRequest('/v1/chat/completions', {
        method: 'POST',
        body: req,
        headers: {
          'idempotency-key': callOpts?.idempotencyKey,
          'x-vajra-approval-token': callOpts?.approvalToken,
          traceparent: callOpts?.traceparent,
        },
      });
      if (status === 202) {
        return {
          kind: 'pending_approval',
          pending: parseOrThrow(pendingApprovalResponseSchema, json, status),
        };
      }
      const replayCheck = idempotentReplayResponseSchema.safeParse(json);
      if (replayCheck.success) {
        return { kind: 'idempotent_replay', replay: replayCheck.data };
      }
      return {
        kind: 'completed',
        response: parseOrThrow(chatCompletionResponseSchema, json, status),
      };
    },

    async listProviders() {
      const { status, json } = await doRequest('/v1/providers', { method: 'GET' });
      return parseOrThrow(providersListResponseSchema, json, status);
    },

    async getRequest(id) {
      const { status, json } = await doRequest(`/v1/requests/${encodeURIComponent(id)}`, {
        method: 'GET',
      });
      return parseOrThrow(processingRequestRecordSchema, json, status);
    },

    async getDecision(id) {
      const { status, json } = await doRequest(`/v1/decisions/${encodeURIComponent(id)}`, {
        method: 'GET',
      });
      return parseOrThrow(securityDecisionRecordSchema, json, status);
    },

    async listAuditEvents(query) {
      const validated = auditEventsQuerySchema.parse(query ?? {});
      const params = new URLSearchParams({ limit: String(validated.limit) });
      if (validated.cursor !== undefined) params.set('cursor', validated.cursor);
      const { status, json } = await doRequest(`/v1/audit-events?${params.toString()}`, {
        method: 'GET',
      });
      return parseOrThrow(paginatedAuditEventsResponseSchema, json, status);
    },

    async listLedgerEvents(query) {
      const validated = ledgerEventsQuerySchema.parse(query ?? {});
      const params = new URLSearchParams({ limit: String(validated.limit) });
      if (validated.afterSeq !== undefined) params.set('afterSeq', String(validated.afterSeq));
      const { status, json } = await doRequest(`/v1/ledger/events?${params.toString()}`, {
        method: 'GET',
      });
      return parseOrThrow(paginatedLedgerEventsResponseSchema, json, status);
    },

    async verifyLedger() {
      const { status, json } = await doRequest('/v1/ledger/verify', { method: 'GET' });
      return parseOrThrow(ledgerVerifyResponseSchema, json, status);
    },

    async createDeletionRequest(input, reqOpts) {
      const body = createDeletionRequestSchema.parse(input);
      const { status, json } = await doRequest('/v1/deletion-requests', {
        method: 'POST',
        body,
        headers: { traceparent: reqOpts?.traceparent },
      });
      return parseOrThrow(deletionRequestAcceptedResponseSchema, json, status);
    },

    async getDeletionRequest(id) {
      const { status, json } = await doRequest(`/v1/deletion-requests/${encodeURIComponent(id)}`, {
        method: 'GET',
      });
      return parseOrThrow(deletionJobRecordSchema, json, status);
    },

    async retryDeletionRequest(id) {
      const { status, json } = await doRequest(
        `/v1/deletion-requests/${encodeURIComponent(id)}/retry`,
        { method: 'POST' },
      );
      return parseOrThrow(deletionJobRecordSchema, json, status);
    },
  };
}
