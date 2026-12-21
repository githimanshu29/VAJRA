import { z } from 'zod';

export const healthLiveResponseSchema = z.strictObject({
  status: z.literal('live'),
  service: z.string().min(1),
  version: z.string().min(1),
  timestamp: z.iso.datetime(),
});

export type HealthLiveResponse = z.infer<typeof healthLiveResponseSchema>;

export const healthCheckItemSchema = z.strictObject({
  status: z.enum(['ok', 'error']),
});

export const healthReadyResponseSchema = z.strictObject({
  status: z.enum(['ready', 'not_ready']),
  service: z.string().min(1),
  version: z.string().min(1),
  timestamp: z.iso.datetime(),
  checks: z.record(z.string(), healthCheckItemSchema),
});

export type HealthReadyResponse = z.infer<typeof healthReadyResponseSchema>;

export const safeValidationIssueSchema = z.strictObject({
  path: z.string(),
  code: z.string(),
});

export type SafeValidationIssue = z.infer<typeof safeValidationIssueSchema>;

export const apiErrorResponseSchema = z.strictObject({
  error: z.strictObject({
    code: z.string().min(1),
    type: z.enum([
      'invalid_request_error',
      'authentication_error',
      'authorization_error',
      'rate_limit_error',
      'conflict_error',
      'policy_violation',
      'service_unavailable',
      'not_found',
      'internal_error',
    ]),
    message: z.string().min(1),
    requestId: z.string().min(1),
    decisionId: z.string().min(1).optional(),
    ruleIds: z.array(z.string()).optional(),
    issues: z.array(safeValidationIssueSchema).optional(),
  }),
});

export type ApiErrorResponse = z.infer<typeof apiErrorResponseSchema>;

export const pendingApprovalResponseSchema = z.strictObject({
  status: z.literal('pending_approval'),
  requestId: z.string().min(1),
  decisionId: z.string().min(1),
  ruleIds: z.array(z.string()),
  message: z.string().min(1),
});

export type PendingApprovalResponse = z.infer<typeof pendingApprovalResponseSchema>;

/**
 * Extracts only field paths and issue codes so raw request values
 * or PII can never be echoed back in validation error responses.
 */
export function formatSafeZodIssues(error: z.ZodError): SafeValidationIssue[] {
  return error.issues.map((issue) => ({
    path: issue.path.map(String).join('.'),
    code: issue.code,
  }));
}
