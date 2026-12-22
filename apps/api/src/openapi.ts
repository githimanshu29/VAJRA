import { z } from 'zod';
import {
  apiErrorResponseSchema,
  applicationPurposesResponseSchema,
  approvalDecisionRequestSchema,
  approvalDecisionResponseSchema,
  approvalPreviewResponseSchema,
  auditEventRecordSchema,
  chatCompletionRequestSchema,
  chatCompletionResponseSchema,
  createDeletionRequestSchema,
  deletionJobRecordSchema,
  deletionRequestAcceptedResponseSchema,
  healthLiveResponseSchema,
  healthReadyResponseSchema,
  idempotentReplayResponseSchema,
  ledgerEventRecordSchema,
  ledgerVerifyResponseSchema,
  paginatedAuditEventsResponseSchema,
  paginatedLedgerEventsResponseSchema,
  pendingApprovalResponseSchema,
  processingRequestRecordSchema,
  providerPolicySchema,
  providersListResponseSchema,
  securityDecisionRecordSchema,
  updateApplicationPurposesRequestSchema,
  upsertProviderPolicyRequestSchema,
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
        ProvidersListResponse: toOpenApiSchema(providersListResponseSchema),
        ProviderPolicy: toOpenApiSchema(providerPolicySchema),
        UpsertProviderPolicyRequest: toOpenApiSchema(upsertProviderPolicyRequestSchema),
        ApplicationPurposesResponse: toOpenApiSchema(applicationPurposesResponseSchema),
        UpdateApplicationPurposesRequest: toOpenApiSchema(updateApplicationPurposesRequestSchema),
        IdempotentReplayResponse: toOpenApiSchema(idempotentReplayResponseSchema),
        PendingApprovalResponse: toOpenApiSchema(pendingApprovalResponseSchema),
        ApprovalPreviewResponse: toOpenApiSchema(approvalPreviewResponseSchema),
        ApprovalDecisionRequest: toOpenApiSchema(approvalDecisionRequestSchema),
        ApprovalDecisionResponse: toOpenApiSchema(approvalDecisionResponseSchema),
        ProcessingRequestRecord: toOpenApiSchema(processingRequestRecordSchema),
        SecurityDecisionRecord: toOpenApiSchema(securityDecisionRecordSchema),
        AuditEventRecord: toOpenApiSchema(auditEventRecordSchema),
        PaginatedAuditEventsResponse: toOpenApiSchema(paginatedAuditEventsResponseSchema),
        LedgerEventRecord: toOpenApiSchema(ledgerEventRecordSchema),
        PaginatedLedgerEventsResponse: toOpenApiSchema(paginatedLedgerEventsResponseSchema),
        LedgerVerifyResponse: toOpenApiSchema(ledgerVerifyResponseSchema),
        CreateDeletionRequest: toOpenApiSchema(createDeletionRequestSchema),
        DeletionJobRecord: toOpenApiSchema(deletionJobRecordSchema),
        DeletionRequestAcceptedResponse: toOpenApiSchema(deletionRequestAcceptedResponseSchema),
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
      '/v1/providers': {
        get: {
          tags: ['Gateway'],
          summary: 'List configured downstream LLM providers and failover cooldown status',
          security: v1Security,
          responses: {
            '200': {
              description: 'Safe non-secret provider availability for UI selection',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ProvidersListResponse' },
                },
              },
            },
            '401': errorResponse('Missing or invalid API key'),
            '403': errorResponse('Insufficient API key scope'),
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
            {
              name: 'X-VAJRA-Approval-Token',
              in: 'header',
              required: false,
              schema: { type: 'string', minLength: 1 },
              description:
                'Optional single-use Ed25519 approval token (ADR-0006) accompanying resubmission of an exact pending_approval payload. Re-runs auth, purpose check, PII inspection, Warden, Vault redaction, and egress verification.',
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
      '/v1/approvals/{requestId}/preview': {
        get: {
          tags: ['Governance'],
          summary: 'Fetch privacy-safe preview of a pending human-approval request',
          'x-vajra-required-scopes': ['approvals:read'],
          security: v1Security,
          parameters: [
            {
              name: 'requestId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          responses: {
            '200': {
              description: 'Privacy-safe approval preview (no raw prompts or raw PII)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ApprovalPreviewResponse' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing approvals:read scope'),
            '404': errorResponse('Approval request not found in authenticated tenant scope'),
            '503': errorResponse('Approval service unavailable'),
          },
        },
      },
      '/v1/approvals/{requestId}/decide': {
        post: {
          tags: ['Governance'],
          summary: 'Approve (mint one-time Ed25519 token) or reject a pending review request',
          'x-vajra-required-scopes': ['approvals:decide'],
          security: v1Security,
          parameters: [
            {
              name: 'requestId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ApprovalDecisionRequest' },
              },
            },
          },
          responses: {
            '200': {
              description:
                'Approval decision recorded (one-time token returned once when approved)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ApprovalDecisionResponse' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter or decision payload'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing approvals:decide scope'),
            '404': errorResponse('Approval request not found in authenticated tenant scope'),
            '409': errorResponse('Decision is not a pending REQUIRE_HUMAN_APPROVAL record'),
            '503': errorResponse('Approval service or signer unavailable'),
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
      '/v1/ledger/events': {
        get: {
          tags: ['Governance'],
          summary: 'List tenant-scoped hash-chained Ledger events',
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
              name: 'afterSeq',
              in: 'query',
              required: false,
              schema: { type: 'integer', minimum: 0 },
            },
          ],
          responses: {
            '200': {
              description: 'Paginated tamper-evident ledger metadata (no raw prompts or PII)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/PaginatedLedgerEventsResponse' },
                },
              },
            },
            '400': errorResponse('Invalid query parameters'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing audit:read scope'),
            '503': errorResponse('Ledger unavailable'),
          },
        },
      },
      '/v1/ledger/verify': {
        get: {
          tags: ['Governance'],
          summary: 'Verify tenant Ledger hash-chain, Merkle roots, signatures, and anchors',
          'x-vajra-required-scopes': ['audit:read'],
          security: v1Security,
          responses: {
            '200': {
              description:
                'Tamper-evident verification result (status intact or tampered; x-vajra-ledger-intact header)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/LedgerVerifyResponse' },
                },
              },
            },
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing audit:read scope'),
            '503': errorResponse('Ledger unavailable'),
          },
        },
      },
      '/v1/deletion-requests': {
        post: {
          tags: ['Governance'],
          summary: 'Start an idempotent data-principal deletion saga (queued via outbox)',
          'x-vajra-required-scopes': ['deletions:write'],
          security: v1Security,
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/CreateDeletionRequest' },
              },
            },
          },
          responses: {
            '200': {
              description: 'Idempotent replay of existing deletion job',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/DeletionRequestAcceptedResponse' },
                },
              },
            },
            '202': {
              description: 'Deletion job queued with transactional outbox event',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/DeletionRequestAcceptedResponse' },
                },
              },
            },
            '400': errorResponse('Invalid payload or idempotency key'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing deletions:write scope'),
            '409': errorResponse('Idempotency key reused for a different principal'),
            '503': errorResponse('Deletion service or PRINCIPAL_REF_SECRET unavailable'),
          },
        },
      },
      '/v1/deletion-requests/{id}': {
        get: {
          tags: ['Governance'],
          summary: 'Get tenant-scoped deletion job progress and step results',
          'x-vajra-required-scopes': ['deletions:read'],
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
              description: 'Deletion job metadata (pseudonymized, no raw PII)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/DeletionJobRecord' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing deletions:read scope'),
            '404': errorResponse('Deletion job not found'),
            '503': errorResponse('Deletion service unavailable'),
          },
        },
      },
      '/v1/deletion-requests/{id}/retry': {
        post: {
          tags: ['Governance'],
          summary: 'Retry a partial, failed, or dead-letter deletion job',
          'x-vajra-required-scopes': ['deletions:write'],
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
              description: 'Deletion job requeued (or unchanged if already completed/queued)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/DeletionJobRecord' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing deletions:write scope'),
            '404': errorResponse('Deletion job not found'),
            '503': errorResponse('Deletion service unavailable'),
          },
        },
      },
      '/v1/admin/provider-policies/{applicationId}': {
        get: {
          tags: ['Governance'],
          summary: 'Read tenant-scoped provider allowlist policy for an application',
          'x-vajra-required-scopes': ['admin:policies:read'],
          security: v1Security,
          parameters: [
            {
              name: 'applicationId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          responses: {
            '200': {
              description: 'Current provider policy',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ProviderPolicy' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing admin:policies:read scope'),
            '404': errorResponse('Provider policy not found'),
            '503': errorResponse('Provider policy repository unavailable'),
          },
        },
        put: {
          tags: ['Governance'],
          summary: 'Create or replace provider allowlist policy (requires governance_admin role)',
          'x-vajra-required-scopes': ['admin:policies:write'],
          security: v1Security,
          parameters: [
            {
              name: 'applicationId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/UpsertProviderPolicyRequest' },
              },
            },
          },
          responses: {
            '200': {
              description: 'Updated provider policy',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ProviderPolicy' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter or payload'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing admin:policies:write scope'),
            '404': errorResponse('Application not found in authenticated tenant scope'),
            '503': errorResponse('Privileged governance admin repository unavailable'),
          },
        },
      },
      '/v1/admin/applications/{applicationId}/purposes': {
        get: {
          tags: ['Governance'],
          summary: 'Read registered processing purposes for an application',
          'x-vajra-required-scopes': ['admin:policies:read'],
          security: v1Security,
          parameters: [
            {
              name: 'applicationId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          responses: {
            '200': {
              description: 'Current registered purposes',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ApplicationPurposesResponse' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing admin:policies:read scope'),
            '404': errorResponse('Application not found in authenticated tenant scope'),
            '503': errorResponse('Governance read repository unavailable'),
          },
        },
        put: {
          tags: ['Governance'],
          summary:
            'Replace registered processing purposes for an application (requires governance_admin role)',
          'x-vajra-required-scopes': ['admin:policies:write'],
          security: v1Security,
          parameters: [
            {
              name: 'applicationId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/UpdateApplicationPurposesRequest' },
              },
            },
          },
          responses: {
            '200': {
              description: 'Updated allowed purposes (auth cache invalidated)',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ApplicationPurposesResponse' },
                },
              },
            },
            '400': errorResponse('Invalid UUID parameter or payload'),
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing admin:policies:write scope'),
            '404': errorResponse('Application not found in authenticated tenant scope'),
            '503': errorResponse('Privileged governance admin repository unavailable'),
          },
        },
      },
      '/v1/metrics': {
        get: {
          tags: ['Governance'],
          summary: 'Expose Prometheus-format operational metrics (privacy-safe)',
          'x-vajra-required-scopes': ['audit:read'],
          security: v1Security,
          responses: {
            '200': {
              description: 'Prometheus exposition text/plain metrics',
              content: { 'text/plain': { schema: { type: 'string' } } },
            },
            '401': errorResponse('Authentication failed'),
            '403': errorResponse('API key missing audit:read scope'),
          },
        },
      },
    },
  };
}
