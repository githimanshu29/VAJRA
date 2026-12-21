import { z } from 'zod';
import { decisionLevelSchema, decisionRouteSchema } from './decision.js';

export const uuidParamSchema = z.uuid();

export const idempotencyKeySchema = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/, {
  error: 'Idempotency-Key must be 1-128 chars of [A-Za-z0-9._:-]',
});

export const processingRequestStatusSchema = z.enum([
  'received',
  'processing',
  'completed',
  'blocked',
  'pending_approval',
  'failed',
]);
export type ProcessingRequestStatus = z.infer<typeof processingRequestStatusSchema>;

export const actorTypeSchema = z.enum(['api_key', 'member', 'system', 'worker']);
export type ActorType = z.infer<typeof actorTypeSchema>;

export const dataPrincipalRefSchema = z.string().regex(/^dp_v1_[a-f0-9]{64}$/, {
  error: 'data_principal_ref must be a keyed dp_v1_ SHA-256 pseudonym',
});
export type DataPrincipalRef = z.infer<typeof dataPrincipalRefSchema>;

export const processingRequestRecordSchema = z.strictObject({
  id: z.uuid(),
  correlationId: z.string().min(1),
  idempotencyKey: z.string().min(1).nullable(),
  dataPrincipalRef: dataPrincipalRefSchema.nullable(),
  status: processingRequestStatusSchema,
  route: decisionRouteSchema.nullable(),
  model: z.string().min(1),
  purpose: z.string().min(1).nullable(),
  httpStatus: z.number().int().min(100).max(599).nullable(),
  createdAt: z.iso.datetime(),
  completedAt: z.iso.datetime().nullable(),
});
export type ProcessingRequestRecord = z.infer<typeof processingRequestRecordSchema>;

export const securityDecisionRecordSchema = z.strictObject({
  id: z.uuid(),
  requestId: z.uuid(),
  baseDecision: decisionLevelSchema,
  finalDecision: decisionLevelSchema,
  route: decisionRouteSchema,
  policyVersion: z.string().min(1),
  reasonCode: z.string().min(1),
  ruleIds: z.array(z.string()),
  createdAt: z.iso.datetime(),
});
export type SecurityDecisionRecord = z.infer<typeof securityDecisionRecordSchema>;

export const auditEventRecordSchema = z.strictObject({
  id: z.uuid(),
  requestId: z.uuid().nullable(),
  correlationId: z.string().min(1),
  eventType: z.string().min(1),
  outcome: z.string().min(1),
  actorType: actorTypeSchema,
  actorId: z.uuid().nullable(),
  policyVersion: z.string().min(1).nullable(),
  metadata: z.record(z.string(), z.unknown()),
  createdAt: z.iso.datetime(),
});
export type AuditEventRecord = z.infer<typeof auditEventRecordSchema>;

export const auditEventsQuerySchema = z.strictObject({
  limit: z.coerce.number().int().min(1).max(100).default(25),
  cursor: z.string().min(1).max(256).optional(),
});
export type AuditEventsQuery = z.infer<typeof auditEventsQuerySchema>;

export const paginatedAuditEventsResponseSchema = z.strictObject({
  items: z.array(auditEventRecordSchema),
  nextCursor: z.string().min(1).nullable(),
  limit: z.number().int().min(1).max(100),
});
export type PaginatedAuditEventsResponse = z.infer<typeof paginatedAuditEventsResponseSchema>;

export const idempotentReplayResponseSchema = z.strictObject({
  idempotentReplay: z.literal(true),
  request: processingRequestRecordSchema,
});
export type IdempotentReplayResponse = z.infer<typeof idempotentReplayResponseSchema>;
