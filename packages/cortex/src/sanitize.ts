import crypto from 'node:crypto';
import {
  cortexSanitizedStateSchema,
  type ChatCompletionRequest,
  type CortexConsentSummary,
  type CortexFindingSummary,
  type CortexSanitizedState,
  type PiiInspectionResult,
  type PolicyDecision,
} from '@vajra/shared-types';

export interface SanitizeCortexStateInput {
  readonly threadId?: string | undefined;
  readonly tenantId: string;
  readonly requestId: string;
  readonly request: ChatCompletionRequest;
  readonly dataPrincipalRef: string | null;
  readonly inspections: readonly PiiInspectionResult[];
  readonly decision: PolicyDecision;
  readonly jurisdiction?: string | undefined;
  readonly consentSummary?: CortexConsentSummary | undefined;
}

const MAX_FINDING_SUMMARIES = 200;

/**
 * Constructs a strictly metadata-only sanitized state snapshot for Cortex agents.
 * Raw prompt messages, raw PII matches, API keys, DEKs, and raw principal references
 * are never copied into agent state.
 */
export function sanitizeCortexState(input: SanitizeCortexStateInput): CortexSanitizedState {
  const findingSummaries: CortexFindingSummary[] = [];
  let obfuscationDetected = false;

  for (const inspection of input.inspections) {
    if (inspection.obfuscationDetected) {
      obfuscationDetected = true;
    }
    for (const finding of inspection.findings) {
      if (findingSummaries.length >= MAX_FINDING_SUMMARIES) {
        break;
      }
      findingSummaries.push({
        entityType: finding.entityType,
        confidence: finding.confidence,
        confidenceTier: finding.confidenceTier,
        validationStatus: finding.validationStatus,
        sensitivity: finding.sensitivity,
        viewId: finding.viewId,
        start: finding.start,
        end: finding.end,
      });
    }
  }

  const totalCharLength = input.request.messages.reduce((sum, msg) => sum + msg.content.length, 0);

  return cortexSanitizedStateSchema.parse({
    threadId: input.threadId ?? crypto.randomUUID(),
    tenantId: input.tenantId,
    requestId: input.requestId,
    model: input.request.model,
    registeredPurpose: input.request.metadata?.purpose ?? null,
    dataPrincipalRef: input.dataPrincipalRef,
    baseDecision: input.decision.decision,
    baseRuleIds: [...input.decision.ruleIds],
    baseReasonCode: input.decision.reasonCode,
    policyVersion: input.decision.policyVersion,
    findingSummaries,
    obfuscationDetected,
    messageCount: input.request.messages.length,
    totalCharLength,
    jurisdiction: input.jurisdiction ?? 'IN',
    consentSummary: input.consentSummary ?? {
      hasActiveConsent: null,
      purpose: input.request.metadata?.purpose ?? null,
      source: 'not_checked',
    },
  });
}
