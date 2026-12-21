import { z } from 'zod';

export const evalCheckResultSchema = z.strictObject({
  caseId: z.string().min(1),
  description: z.string().min(1),
  passed: z.boolean(),
  expectedOutboundCalls: z.number().int().min(0),
  observedOutboundCalls: z.number().int().min(0),
  expectedStatus: z.number().int().min(100).max(599),
  observedStatus: z.number().int().min(100).max(599),
  details: z.string().optional(),
});

export type EvalCheckResult = z.infer<typeof evalCheckResultSchema>;

export const evalCardResultSchema = z.strictObject({
  evalCardId: z.string().min(1),
  title: z.string().min(1),
  mode: z.enum(['seam_unauthenticated', 'authenticated_postgres']),
  datasetVersion: z.string().min(1),
  policyVersion: z.string().min(1),
  executedAt: z.iso.datetime(),
  passed: z.boolean(),
  totalCases: z.number().int().min(1),
  passedCases: z.number().int().min(0),
  failedCases: z.number().int().min(0),
  blockedRequestsReachingProvider: z.number().int().min(0),
  checks: z.array(evalCheckResultSchema),
});

export type EvalCardResult = z.infer<typeof evalCardResultSchema>;
