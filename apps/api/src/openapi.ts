import { z } from 'zod';
import {
  apiErrorResponseSchema,
  auditEventRecordSchema,
  chatCompletionRequestSchema,
  chatCompletionResponseSchema,
  healthLiveResponseSchema,
  healthReadyResponseSchema,
  idempotentReplayResponseSchema,
  paginatedAuditEventsResponseSchema,
  pendingApprovalResponseSchema,
  processingRequestRecordSchema,
  securityDecisionRecordSchema,
} from '@vajra/shared-types';
import { SERVICE_VERSION } from './app.js';

function toOpenApiSchema(schema: z.ZodType): Record<string, unknown> {
  const converted = z.toJSONSchema(schema, {
    target: 'draft-2020-12',
    unrepresentable: 'any',
  }) as Record<string, unknown>;
  // OpenAPI 3.1 embeds component schemas under a document-level dialect, so omit per-schema $schema.
  const { $schema: _ignored, ...rest } = converted;
  return rest;
}

const errorRef = { $ref: '#/components/schemas/ApiErrorResponse' };
const v1Security = [{ bearerAuth: [] }, { apiKeyAuth: [] }];

function errorResponse(description: string) {
  return {
    description,
    content: { 'application/json': { schema: errorRef } },
  };
}

export function buildOpenApiDocument(): Record<string, unknown> {
  return {
    openapi: '3.1.0',
    info: {
      title: 'VAJRA Sentinel API',
      version: SERVICE_VERSION,
      description:
        'OpenAI-compatible subset AI privacy, security, and governance gateway (DPDP-aligned technical prototype — not legally certified software).',
    },
    servers: [{ url: 'http://127.0.0.1:3000', description: 'Local development server' }],
    tags: [
      { name: 'Health', description: 'Unauthenticated liveness and readiness probes' },
      { name: 'Gateway', description: 'Protected LLM completion proxy (subset)' },
      { name: 'Governance', description: 'Tenant-scoped request, decision, and audit metadata' },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'vajra_<16-hex-prefix>_<43-char-secret>',
          description: 'Opaque VAJRA API key verified with Argon2id.',
        },
        apiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'x-api-key',
          description: 'Alternative API key header. Conflicting headers are rejected with 401.',
        },
      },
      schemas: {
        HealthLiveResponse: toOpenApiSchema(healthLiveResponseSchema),
        HealthReadyResponse: toOpenApiSchema(healthReadyResponseSchema),
        ChatCompletionRequest: toOpenApiSchema(chatCompletionRequestSchema),
        ChatCompletionResponse: toOpenApiSchema(chatCompletionResponseSchema),
        IdempotentReplayResponse: toOpenApiSchema(idempotentReplayResponseSchema),
        PendingApprovalResponse: toOpenApiSchema(pendingApprovalResponseSchema),
        ProcessingRequestRecord: toOpenApiSchema(processingRequestRecordSchema),
        SecurityDecisionRecord: toOpenApiSchema(securityDecisionRecordSchema),
        AuditEventRecord: toOpenApiSchema(auditEventRecordSchema),
        PaginatedAuditEventsResponse: toOpenApiSchema(paginatedAuditEventsResponseSchema),
        ApiErrorResponse: toOpenApiSchema(apiErrorResponseSchema),
      },
    },
    paths: {
      '/health/live': {
        get: {
          tags: ['Health'],
          summary: 'Liveness probe',
          responses: {
            '200': {
              description: 'Process is alive',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/HealthLiveResponse' },
                },
              },
            },
          },
        },
      },
      '/health/ready': {
        get: {
          tags: ['Health'],
          summary: 'Readiness probe',
          responses: {
            '200': {
              description: 'All registered readiness checks passed',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/HealthReadyResponse' },
                },
              },
            },
            '503': {
              description: 'One or more readiness checks failed',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/HealthReadyResponse' },
                },
              },
            },
          },
        },
      },
      '/v1/chat/completions': {
        post: {
          tags: ['Gateway'],
          summary: 'Protected chat completion (OpenAI-compatible strict subset)',
          description:
            'Non-streaming subset only. Unknown fields (including tenantId) and stream=true are rejected. Requires scope `chat:complete`.',
          'x-vajra-required-scopes': ['chat:complete'],
          'x-vajra-unsupported-openai-params': [
            'stream=true',
            'tools',
            'tool_choice',
            'functions',
            'function_call',
            'response_format',
            'n',
            'stop',
            'presence_penalty',
            'frequency_penalty',
            'logit_bias',
            'user',
          ],
          security: v1Security,
          parameters: [
            {
              name: 'Idempotency-Key',
              in: 'header',
              required: false,
              schema: { type: 'string', pattern: '^[A-Za-z0-9._:-]{1,128}$' },
              description:
                'Optional tenant-scoped idempotency key. Same key + same canonical request hash returns 200 status replay metadata (not the cached completion body); same key + different payload returns 409.',
            },
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ChatCompletionRequest' },
              },
            },
          },
          responses: {
            '200': {
              description:
                'Allowed unmodified completion response (internal metadata stripped before provider egress), or status replay metadata (with x-idempotency-replayed: true)',
              content: {
                'application/json': {
                  schema: {
                    oneOf: [
                      { $ref: '#/components/schemas/ChatCompletionResponse' },
                      { $ref: '#/components/schemas/IdempotentReplayResponse' },
                    ],
                  },
                },
              },
            },
            '202': {
              description: 'Request requires human approval before provider egress',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/PendingApprovalResponse' },
                },
              },
            },
            '400': errorResponse('Malformed JSON, invalid Idempotency-Key, or schema error'),
            '401': errorResponse('Missing, invalid, conflicting, revoked, or expired API key'),
            '403': errorResponse(
              'Blocked by Warden policy, unregistered application processing purpose, or API key missing chat:complete scope',
            ),
            '409': errorResponse('Duplicate Idempotency-Key with different request payload'),
            '413': errorResponse('Request body exceeds maximum allowed size'),
            '429': errorResponse('IP, tenant, or API-key rate limit exceeded'),
            '503': errorResponse(
              'Fail-closed policy/persistence/redaction/provider/concurrency error',
            ),
          },
        },
      },
      '/v1/requests/{id}': {
        get: {
          tags: ['Governance'],
          summary: 'Fetch tenant-scoped processing request metadata',
          'x-vajra-required-scopes': ['requests:read'],
          security: v1Security,
          parameters: [
            {
              name: 'id',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          responses: {
            '200': {
              description: 'Processing request metadata (no raw prompts)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ProcessingRequestRecord' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing requests:read scope'),
            '404': errorResponse('Request not found in authenticated tenant scope'),
            '429': errorResponse('Rate limit exceeded'),
            '503': errorResponse('Persistence unavailable or concurrency limit reached'),
          },
        },
      },
      '/v1/decisions/{id}': {
        get: {
          tags: ['Governance'],
          summary: 'Fetch tenant-scoped security decision metadata',
          'x-vajra-required-scopes': ['decisions:read'],
          security: v1Security,
          parameters: [
            {
              name: 'id',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          responses: {
            '200': {
              description: 'Security decision metadata',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/SecurityDecisionRecord' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing decisions:read scope'),
            '404': errorResponse('Decision not found in authenticated tenant scope'),
            '429': errorResponse('Rate limit exceeded'),
            '503': errorResponse('Persistence unavailable or concurrency limit reached'),
          },
        },
      },
      '/v1/audit-events': {
        get: {
          tags: ['Governance'],
          summary: 'List paginated tenant-scoped audit event metadata',
          'x-vajra-required-scopes': ['audit:read'],
          security: v1Security,
          parameters: [
            {
              name: 'limit',
              in: 'query',
              required: false,
              schema: { type: 'integer', minimum: 1, maximum: 100, default: 25 },
            },
            {
              name: 'cursor',
              in: 'query',
              required: false,
              schema: { type: 'string', minLength: 1, maxLength: 256 },
            },
          ],
          responses: {
            '200': {
              description: 'Paginated audit metadata (no raw prompts or PII)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/PaginatedAuditEventsResponse' },
                },
              },
            },
            '400': errorResponse('Invalid query parameters or pagination cursor'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing audit:read scope'),
            '429': errorResponse('Rate limit exceeded'),
            '503': errorResponse('Persistence unavailable or concurrency limit reached'),
          },
        },
      },
    },
  };
}
