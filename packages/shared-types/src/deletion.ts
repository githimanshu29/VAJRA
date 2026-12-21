import { z } from 'zod';
import { dataPrincipalRefSchema } from './sentinel.js';

export const deletionJobStatusSchema = z.enum([
  'queued',
  'running',
  'completed',
  'partial',
  'failed',
  'dead_letter',
]);
export type DeletionJobStatus = z.infer<typeof deletionJobStatusSchema>;

export const deletionStepStatusSchema = z.enum([
  'completed',
  'skipped_not_applicable',
  'failed',
  'not_supported_by_provider',
]);
export type DeletionStepStatus = z.infer<typeof deletionStepStatusSchema>;

export const deletionStepResultSchema = z.strictObject({
  status: deletionStepStatusSchema,
  affectedCount: z.number().int().min(0),
  detail: z.string().min(1).max(256),
  updatedAt: z.iso.datetime(),
});
export type DeletionStepResult = z.infer<typeof deletionStepResultSchema>;

export const createDeletionRequestSchema = z.strictObject({
  dataPrincipalRef: z.string().min(1).max(128),
  idempotencyKey: z
    .string()
    .regex(/^[A-Za-z0-9._:-]{1,128}$/, {
      error: 'Idempotency key must be 1-128 chars of [A-Za-z0-9._:-].',
    })
    .optional(),
  reasonCode: z
    .string()
    .regex(/^[a-z0-9_:-]{1,64}$/)
    .default('data_principal_erasure'),
});
export type CreateDeletionRequest = z.infer<typeof createDeletionRequestSchema>;

export const deletionJobRecordSchema = z.strictObject({
  id: z.uuid(),
  tenantId: z.uuid(),
  applicationId: z.uuid(),
  correlationId: z.string().min(1).max(128),
  traceId: z
    .string()
    .regex(/^[a-f0-9]{32}$/)
    .nullable(),
  idempotencyKey: z.string().min(1).max(128),
  dataPrincipalRef: dataPrincipalRefSchema,
  reasonCode: z.string().min(1).max(64),
  status: deletionJobStatusSchema,
  attempts: z.number().int().min(0),
  maxAttempts: z.number().int().min(1).max(20),
  stepResults: z.record(z.string(), deletionStepResultSchema),
  providerDeletionClaimed: z.literal(false),
  lastErrorCode: z.string().max(128).nullable(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
  completedAt: z.iso.datetime().nullable(),
});
export type DeletionJobRecord = z.infer<typeof deletionJobRecordSchema>;

export const deletionRequestAcceptedResponseSchema = z.strictObject({
  idempotentReplay: z.boolean(),
  job: deletionJobRecordSchema,
  disclosure: z.string().min(1),
});
export type DeletionRequestAcceptedResponse = z.infer<typeof deletionRequestAcceptedResponseSchema>;

export const outboxEventStatusSchema = z.enum(['pending', 'dispatched', 'dead_letter']);
export type OutboxEventStatus = z.infer<typeof outboxEventStatusSchema>;

export const outboxEventRecordSchema = z.strictObject({
  id: z.uuid(),
  tenantId: z.uuid(),
  jobType: z.string().min(1).max(128),
  aggregateId: z.uuid(),
  idempotencyKey: z.string().min(1).max(128),
  traceId: z
    .string()
    .regex(/^[a-f0-9]{32}$/)
    .nullable(),
  payload: z.record(z.string(), z.unknown()),
  status: outboxEventStatusSchema,
  attempts: z.number().int().min(0),
  maxAttempts: z.number().int().min(1),
  lastErrorCode: z.string().max(128).nullable(),
  nextAttemptAt: z.iso.datetime(),
  createdAt: z.iso.datetime(),
  dispatchedAt: z.iso.datetime().nullable(),
});
export type OutboxEventRecord = z.infer<typeof outboxEventRecordSchema>;
