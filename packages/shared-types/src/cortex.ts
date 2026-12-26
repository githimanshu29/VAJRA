import { z } from 'zod';
import { decisionLevelSchema } from './decision.js';
import { policyCitationClaimSchema, retrievedPassageSchema } from './lexicon.js';
import {
  piiConfidenceTierSchema,
  piiEntityTypeSchema,
  piiSensitivitySchema,
  piiValidationStatusSchema,
  piiViewIdSchema,
} from './pii.js';
import { dataPrincipalRefSchema } from './sentinel.js';

export const CORTEX_AGENT_IDS = [
  'classifier',
  'policy_analyst',
  'risk_assessor',
  'remediation',
] as const;

export const cortexAgentIdSchema = z.enum(CORTEX_AGENT_IDS);
export type CortexAgentId = z.infer<typeof cortexAgentIdSchema>;

export const CORTEX_TOOL_NAMES = ['lexicon_search', 'consent_lookup', 'policy_catalog'] as const;

export const cortexToolNameSchema = z.enum(CORTEX_TOOL_NAMES);
export type CortexToolName = z.infer<typeof cortexToolNameSchema>;

/**
 * Hard per-execution safety budgets for Cortex runs.
 */
export const cortexBudgetSchema = z.strictObject({
  maxSteps: z.number().int().min(1).max(32).default(8),
  maxModelCalls: z.number().int().min(1).max(64).optional(),
  maxToolCalls: z.number().int().min(1).max(20).default(6),
  maxTokens: z.number().int().min(64).max(32_768).default(4096),
  maxWallClockMs: z.number().int().min(50).max(30_000).default(5000),
  maxRetries: z.number().int().min(0).max(3).default(1),
  maxCostUsd: z.number().min(0).optional(),
});
export type CortexBudget = z.infer<typeof cortexBudgetSchema>;

/**
 * Privacy-safe finding metadata passed to Cortex. Never includes raw PII text.
 */
export const cortexFindingSummarySchema = z.strictObject({
  entityType: piiEntityTypeSchema,
  confidence: z.number().min(0).max(1),
  confidenceTier: piiConfidenceTierSchema,
  validationStatus: piiValidationStatusSchema,
  sensitivity: piiSensitivitySchema,
  viewId: piiViewIdSchema,
  start: z.number().int().min(0),
  end: z.number().int().min(1),
});
export type CortexFindingSummary = z.infer<typeof cortexFindingSummarySchema>;

/**
 * Structured consent state read strictly from deterministic records.
 * Agents cannot modify or manufacture consent.
 */
export const consentStatusSchema = z.enum([
  'granted',
  'withdrawn',
  'missing',
  'not_required',
  'expired',
]);
export type ConsentStatus = z.infer<typeof consentStatusSchema>;

export const cortexConsentSummarySchema = z.strictObject({
  hasActiveConsent: z.boolean().nullable(),
  consentStatus: consentStatusSchema.optional(),
  consentRequiredForPurpose: z.boolean().optional(),
  purpose: z.string().min(1).max(128).nullable(),
  source: z.enum(['structured_db', 'not_checked']),
});
export type CortexConsentSummary = z.infer<typeof cortexConsentSummarySchema>;

/**
 * Minimal sanitized graph state shared across Cortex agents.
 * `strictObject` prevents accidental inclusion of raw prompts, API keys, DEKs,
 * approval tokens, or Vault token mappings.
 */
export const cortexSanitizedStateSchema = z.strictObject({
  threadId: z.uuid(),
  tenantId: z.uuid(),
  requestId: z.uuid(),
  model: z.string().min(1).max(128),
  registeredPurpose: z.string().min(1).max(128).nullable(),
  dataPrincipalRef: dataPrincipalRefSchema.nullable(),
  baseDecision: decisionLevelSchema,
  baseRuleIds: z.array(z.string().min(1).max(128)),
  baseReasonCode: z.string().min(1).max(128),
  policyVersion: z.string().min(1).max(64),
  findingSummaries: z.array(cortexFindingSummarySchema).max(200),
  obfuscationDetected: z.boolean(),
  messageCount: z.number().int().min(1).max(64),
  totalCharLength: z.number().int().min(0).max(2_048_000),
  jurisdiction: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[A-Z]{2}(?:-[A-Z0-9]{1,8})?$/)
    .default('IN'),
  consentSummary: cortexConsentSummarySchema,
});
export type CortexSanitizedState = z.infer<typeof cortexSanitizedStateSchema>;

export const classifierOutputSchema = z.strictObject({
  agentId: z.literal('classifier'),
  taskCategory: z.enum([
    'general_query',
    'customer_support',
    'kyc_verification',
    'financial_query',
    'ambiguous_evasion',
    'restricted_data',
  ]),
  inferredPurposeFit: z.enum(['aligned', 'unspecified', 'mismatch']),
  sensitivityLevel: z.enum(['low', 'high', 'restricted']),
  confidence: z.number().min(0).max(1),
  rationaleCodes: z.array(z.string().min(1).max(128)).max(16),
});
export type ClassifierOutput = z.infer<typeof classifierOutputSchema>;

export const policyAnalystOutputSchema = z.strictObject({
  agentId: z.literal('policy_analyst'),
  citations: z.array(policyCitationClaimSchema).max(10),
  applicableRuleTags: z.array(z.string().min(1).max(128)).max(16),
  summaryCode: z.string().min(1).max(128),
  confidence: z.number().min(0).max(1),
});
export type PolicyAnalystOutput = z.infer<typeof policyAnalystOutputSchema>;

export const riskContributionSchema = z.strictObject({
  feature: z.string().min(1).max(64),
  delta: z.number(),
  reason: z.string().min(1).max(160),
});
export type RiskContribution = z.infer<typeof riskContributionSchema>;

export const riskAssessorOutputSchema = z.strictObject({
  agentId: z.literal('risk_assessor'),
  riskScore: z.number().min(0).max(1),
  riskLevel: z.enum(['low', 'medium', 'high', 'critical']),
  riskFactors: z.array(z.string().min(1).max(128)).max(16),
  riskContributions: z.array(riskContributionSchema).max(16).optional(),
  recommendedDecision: decisionLevelSchema,
});
export type RiskAssessorOutput = z.infer<typeof riskAssessorOutputSchema>;

export const remediationProposedActionSchema = z.enum([
  'allow_as_is',
  'redact_actionable_pii',
  'request_human_review',
  'block_request',
  'escalate_obfuscation',
]);

export const remediationOutputSchema = z.strictObject({
  agentId: z.literal('remediation'),
  recommendedDecision: decisionLevelSchema,
  proposedActions: z.array(remediationProposedActionSchema).min(1).max(8),
  ruleIds: z.array(z.string().min(1).max(128)).max(16),
  rationaleCodes: z.array(z.string().min(1).max(128)).max(16),
  requiresHumanApproval: z.boolean(),
});
export type RemediationOutput = z.infer<typeof remediationOutputSchema>;

/**
 * Schema-validated tool inputs (tenantId/jurisdiction/classifications are ALWAYS
 * injected by the Tool Gateway, never supplied by agents).
 */
export const lexiconSearchToolInputSchema = z.strictObject({
  query: z.string().min(1).max(512),
  topK: z.number().int().min(1).max(5).default(3),
  mode: z.enum(['sparse_fts', 'dense_vector', 'hybrid_rrf']).default('hybrid_rrf'),
});
export type LexiconSearchToolInput = z.infer<typeof lexiconSearchToolInputSchema>;

export const lexiconSearchToolOutputSchema = z.strictObject({
  passages: z.array(retrievedPassageSchema).max(5),
});
export type LexiconSearchToolOutput = z.infer<typeof lexiconSearchToolOutputSchema>;

export const consentLookupToolInputSchema = z.strictObject({
  purpose: z.string().min(1).max(128),
});
export type ConsentLookupToolInput = z.infer<typeof consentLookupToolInputSchema>;

export const consentLookupToolOutputSchema = cortexConsentSummarySchema;
export type ConsentLookupToolOutput = z.infer<typeof consentLookupToolOutputSchema>;

export const policyCatalogToolInputSchema = z.strictObject({
  policyVersion: z.string().min(1).max(64).optional(),
});
export type PolicyCatalogToolInput = z.infer<typeof policyCatalogToolInputSchema>;

export const policyCatalogToolOutputSchema = z.strictObject({
  policyVersion: z.string().min(1).max(64),
  activeRuleIds: z.array(z.string().min(1).max(128)).max(64),
});
export type PolicyCatalogToolOutput = z.infer<typeof policyCatalogToolOutputSchema>;

export const cortexToolAuditEntrySchema = z.strictObject({
  agentId: cortexAgentIdSchema,
  toolName: cortexToolNameSchema,
  outcome: z.enum(['ok', 'denied_capability', 'denied_budget', 'invalid_input', 'error']),
  latencyMs: z.number().min(0),
});
export type CortexToolAuditEntry = z.infer<typeof cortexToolAuditEntrySchema>;

export const cortexEvaluationResultSchema = z.strictObject({
  threadId: z.uuid(),
  adapterId: z.string().min(1).max(128),
  adapterVersion: z.string().min(1).max(64),
  baseDecision: decisionLevelSchema,
  finalDecision: decisionLevelSchema,
  failedClosed: z.boolean(),
  failureReason: z
    .enum([
      'invalid_agent_output',
      'forged_citation',
      'security_boundary_violation',
      'budget_exceeded',
      'timeout',
      'adapter_error',
    ])
    .nullable(),
  stepsUsed: z.number().int().min(0),
  toolCallsUsed: z.number().int().min(0),
  tokensUsed: z.number().int().min(0),
  inputTokens: z.number().int().min(0).optional(),
  outputTokens: z.number().int().min(0).optional(),
  modelCallsUsed: z.number().int().min(0).optional(),
  costUsd: z.number().nonnegative().nullable().optional(),
  retriesUsed: z.number().int().min(0).optional(),
  durationMs: z.number().min(0),
  classifier: classifierOutputSchema.nullable(),
  policyAnalyst: policyAnalystOutputSchema.nullable(),
  riskAssessor: riskAssessorOutputSchema.nullable(),
  remediation: remediationOutputSchema.nullable(),
  verifiedCitationCount: z.number().int().min(0),
  rejectedInvalidRecommendations: z.number().int().min(0),
  toolAudit: z.array(cortexToolAuditEntrySchema),
});
export type CortexEvaluationResult = z.infer<typeof cortexEvaluationResultSchema>;
