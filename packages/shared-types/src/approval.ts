import { z } from 'zod';
import { decisionLevelSchema } from './decision.js';
import { sha256HexSchema } from './lexicon.js';
import { dataPrincipalRefSchema, processingRequestStatusSchema } from './sentinel.js';

export const APPROVAL_DIGEST_VERSION = 'sha256-canon-v1' as const;
export const APPROVAL_TOKEN_HEADER = 'x-vajra-approval-token' as const;

export const approvalGrantStateSchema = z.enum(['issued', 'consumed', 'expired', 'revoked']);
export type ApprovalGrantState = z.infer<typeof approvalGrantStateSchema>;

/**
 * Signed one-time approval token claims bound strictly to tenant, app, request,
 * decision, canonical payload digest, policy version, expiry, and unique nonce.
 * Never contains raw prompts, raw PII, or raw customer identifiers.
 */
export const approvalTokenClaimsSchema = z.strictObject({
  approvalId: z.uuid(),
  tenantId: z.uuid(),
  applicationId: z.uuid(),
  requestId: z.uuid(),
  decisionId: z.uuid(),
  payloadDigest: sha256HexSchema,
  digestVersion: z.literal(APPROVAL_DIGEST_VERSION),
  policyVersion: z.string().min(1).max(64),
  decisionVersion: z.number().int().min(1),
  approvedRuleIds: z.array(z.string().min(1).max(128)),
  approverId: z.uuid(),
  issuedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  nonce: z.string().regex(/^[A-Za-z0-9_-]{22,128}$/),
});
export type ApprovalTokenClaims = z.infer<typeof approvalTokenClaimsSchema>;

/**
 * Privacy-safe approval review preview returned to authorized reviewers.
 * Never includes raw prompts or unrestricted raw PII.
 */
export const approvalPreviewResponseSchema = z.strictObject({
  requestId: z.uuid(),
  decisionId: z.uuid(),
  status: processingRequestStatusSchema,
  model: z.string().min(1),
  purpose: z.string().min(1).nullable(),
  dataPrincipalRef: dataPrincipalRefSchema.nullable(),
  baseDecision: decisionLevelSchema,
  finalDecision: decisionLevelSchema,
  policyVersion: z.string().min(1),
  reasonCode: z.string().min(1),
  ruleIds: z.array(z.string()),
  createdAt: z.iso.datetime(),
});
export type ApprovalPreviewResponse = z.infer<typeof approvalPreviewResponseSchema>;

export const approvalDecisionRequestSchema = z.strictObject({
  decision: z.enum(['approve', 'reject']),
  ttlSeconds: z.number().int().min(60).max(3600).default(900),
});
export type ApprovalDecisionRequest = z.infer<typeof approvalDecisionRequestSchema>;

export const approvalDecisionResponseSchema = z.discriminatedUnion('status', [
  z.strictObject({
    status: z.literal('approved'),
    approvalId: z.uuid(),
    requestId: z.uuid(),
    decisionId: z.uuid(),
    expiresAt: z.iso.datetime(),
    approvalToken: z.string().min(1),
  }),
  z.strictObject({
    status: z.literal('rejected'),
    requestId: z.uuid(),
    decisionId: z.uuid(),
  }),
]);
export type ApprovalDecisionResponse = z.infer<typeof approvalDecisionResponseSchema>;
