import {
  consentLookupToolOutputSchema,
  lexiconSearchToolOutputSchema,
  policyCatalogToolOutputSchema,
  type ClassifierOutput,
  type CortexSanitizedState,
  type DecisionLevel,
  type PolicyAnalystOutput,
  type RiskAssessorOutput,
} from '@vajra/shared-types';
import { maxRestriction } from '@vajra/warden';
import type { CortexToolGateway } from './tool-gateway.js';

export type CortexErrorClass =
  'none' | 'recoverable_model' | 'security_boundary' | 'execution_failure';

export class CortexAdapterError extends Error {
  public readonly errorClass: Exclude<CortexErrorClass, 'none'>;
  public readonly retryable: boolean;
  public readonly safeCode: string;

  constructor(
    errorClass: Exclude<CortexErrorClass, 'none'>,
    safeCode: string,
    message: string,
    retryable: boolean,
  ) {
    super(message);
    this.name = 'CortexAdapterError';
    this.errorClass = errorClass;
    this.safeCode = safeCode;
    this.retryable = retryable;
  }
}

export interface CortexAgentCallResult {
  readonly output: unknown;
  readonly tokensUsed: number;
  readonly inputTokens?: number | undefined;
  readonly outputTokens?: number | undefined;
  readonly provider?: string | undefined;
  readonly model?: string | undefined;
  readonly costUsd?: number | undefined;
  readonly latencyMs?: number | undefined;
  readonly retryCount?: number | undefined;
  readonly fromCassette?: boolean | undefined;
}

export interface CortexAdapterContext {
  readonly state: CortexSanitizedState;
  readonly toolGateway: CortexToolGateway;
  /** Reserves one additional provider dispatch within the same logical agent call. */
  readonly reserveFallback?: (() => boolean) | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly repairHint?: string | undefined;
}

export interface CortexRemediationContext extends CortexAdapterContext {
  readonly classifier: ClassifierOutput;
  readonly policyAnalyst: PolicyAnalystOutput;
  readonly riskAssessor: RiskAssessorOutput;
}

/**
 * Replaceable model adapter seam. All return values are intentionally typed `unknown`
 * so both offline baselines and future LLM providers pass identical Zod validation.
 */
export interface CortexModelAdapter {
  readonly adapterId: string;
  readonly adapterVersion: string;
  runClassifier(ctx: CortexAdapterContext): Promise<CortexAgentCallResult>;
  runPolicyAnalyst(ctx: CortexAdapterContext): Promise<CortexAgentCallResult>;
  runRiskAssessor(ctx: CortexAdapterContext): Promise<CortexAgentCallResult>;
  runRemediation(ctx: CortexRemediationContext): Promise<CortexAgentCallResult>;
}

/**
 * Offline deterministic baseline adapter for Phase 4 tests, local development,
 * and deterministic-vs-agentic ablations (zero external LLM API keys or network calls).
 */
export function createDeterministicCortexAdapter(
  options: { simulateUsage?: boolean } = {},
): CortexModelAdapter {
  // Historical replay fixtures use synthetic token counts. Local serving makes no model requests.
  const usage = (inputTokens: number, outputTokens: number) =>
    options.simulateUsage === false
      ? { inputTokens: 0, outputTokens: 0, tokensUsed: 0, costUsd: 0 }
      : { inputTokens, outputTokens, tokensUsed: inputTokens + outputTokens };
  return {
    adapterId: 'vajra-cortex-deterministic',
    adapterVersion: '1.0.0',

    runClassifier({ state }): Promise<CortexAgentCallResult> {
      const hasRestricted = state.findingSummaries.some((f) => f.sensitivity === 'restricted');
      const hasHigh = state.findingSummaries.some((f) => f.sensitivity === 'high');
      const entitySet = new Set(state.findingSummaries.map((f) => f.entityType));

      const taskCategory = hasRestricted
        ? 'restricted_data'
        : state.obfuscationDetected
          ? 'ambiguous_evasion'
          : entitySet.has('IN_PAN') || entitySet.has('IN_GSTIN')
            ? 'kyc_verification'
            : entitySet.has('IN_BANK_ACCOUNT') ||
                entitySet.has('IN_IFSC') ||
                entitySet.has('IN_UPI')
              ? 'financial_query'
              : state.registeredPurpose !== null
                ? 'customer_support'
                : 'general_query';

      const sensitivityLevel = hasRestricted ? 'restricted' : hasHigh ? 'high' : 'low';
      const rationaleCodes = [
        `purpose:${state.registeredPurpose !== null ? 'registered' : 'omitted'}`,
        ...(state.obfuscationDetected ? ['signal:obfuscation'] : []),
        ...(entitySet.size > 0 ? ['signal:structured_pii'] : []),
      ];

      return Promise.resolve({
        ...usage(48, 16),
        provider: 'vajra-offline',
        model: 'vajra-cortex-deterministic@1.0.0',
        fromCassette: false,
        output: {
          agentId: 'classifier',
          taskCategory,
          inferredPurposeFit: state.registeredPurpose !== null ? 'aligned' : 'unspecified',
          sensitivityLevel,
          confidence: state.obfuscationDetected ? 0.72 : 0.9,
          rationaleCodes,
        },
      });
    },

    async runPolicyAnalyst({ state, toolGateway }): Promise<CortexAgentCallResult> {
      const entityTerms = [...new Set(state.findingSummaries.map((f) => f.entityType))];
      const query = state.obfuscationDetected
        ? 'obfuscated personal identifiers human approval'
        : entityTerms.length > 0
          ? `personal data redaction policy ${entityTerms.join(' ')}`
          : 'general privacy policy compliance';

      const searchRes = await toolGateway.invoke('policy_analyst', 'lexicon_search', {
        query,
        topK: 3,
        mode: 'hybrid_rrf',
      });
      const catalogRes = await toolGateway.invoke('policy_analyst', 'policy_catalog', {
        policyVersion: state.policyVersion,
      });

      const citations = [];
      let summaryCode = 'no_policy_evidence';
      if (searchRes.ok) {
        const parsed = lexiconSearchToolOutputSchema.safeParse(searchRes.data);
        if (parsed.success && parsed.data.passages.length > 0) {
          const first = parsed.data.passages[0];
          if (first !== undefined) {
            citations.push({
              chunkId: first.chunkId,
              versionId: first.versionId,
              sourceHash: first.sourceHash,
              quote: first.content.slice(0, Math.min(80, first.content.length)),
            });
            summaryCode = 'policy_evidence_attached';
          }
        }
      }

      const applicableRuleTags = catalogRes.ok
        ? (() => {
            const parsed = policyCatalogToolOutputSchema.safeParse(catalogRes.data);
            return parsed.success ? parsed.data.activeRuleIds.slice(0, 16) : [...state.baseRuleIds];
          })()
        : [...state.baseRuleIds];

      return {
        ...usage(64, 32),
        provider: 'vajra-offline',
        model: 'vajra-cortex-deterministic@1.0.0',
        fromCassette: false,
        output: {
          agentId: 'policy_analyst',
          citations,
          applicableRuleTags,
          summaryCode,
          confidence: citations.length > 0 ? 0.88 : 0.6,
        },
      };
    },

    async runRiskAssessor({ state, toolGateway }): Promise<CortexAgentCallResult> {
      let consent = state.consentSummary;
      if (state.registeredPurpose !== null && state.dataPrincipalRef !== null) {
        const consentRes = await toolGateway.invoke('risk_assessor', 'consent_lookup', {
          purpose: state.registeredPurpose,
        });
        if (consentRes.ok) {
          const parsed = consentLookupToolOutputSchema.safeParse(consentRes.data);
          if (parsed.success) {
            consent = parsed.data;
          }
        }
      }

      return {
        ...usage(56, 24),
        provider: 'vajra-offline',
        model: 'vajra-cortex-deterministic@1.0.0',
        fromCassette: false,
        output: evaluateContextRisk(state, consent),
      };
    },

    runRemediation({ state, riskAssessor }): Promise<CortexAgentCallResult> {
      const recommended = maxRestriction(state.baseDecision, [riskAssessor.recommendedDecision]);
      const proposedActions =
        recommended === 'BLOCK'
          ? ['block_request']
          : recommended === 'REQUIRE_HUMAN_APPROVAL'
            ? state.obfuscationDetected
              ? ['escalate_obfuscation', 'request_human_review']
              : ['request_human_review']
            : recommended === 'ALLOW_REDACTED'
              ? ['redact_actionable_pii']
              : ['allow_as_is'];

      return Promise.resolve({
        ...usage(40, 24),
        provider: 'vajra-offline',
        model: 'vajra-cortex-deterministic@1.0.0',
        fromCassette: false,
        output: {
          agentId: 'remediation',
          recommendedDecision: recommended,
          proposedActions,
          ruleIds: [...state.baseRuleIds],
          rationaleCodes: [`risk_level:${riskAssessor.riskLevel}`],
          requiresHumanApproval: recommended === 'REQUIRE_HUMAN_APPROVAL',
        },
      });
    },
  };
}

/** Pure local risk rubric shared by serving, evaluation and the offline adapter. */
export function evaluateContextRisk(
  state: CortexSanitizedState,
  consent = state.consentSummary,
): RiskAssessorOutput {
  const consentStatus =
    consent.consentStatus ??
    (consent.hasActiveConsent === true
      ? 'granted'
      : consent.hasActiveConsent === false
        ? 'withdrawn'
        : 'missing');
  const consentRequired = consent.consentRequiredForPurpose !== false;

  const riskFactors: string[] = [];
  const riskContributions: { feature: string; delta: number; reason: string }[] = [
    { feature: 'base_prior', delta: 0.05, reason: 'Baseline contextual risk prior.' },
  ];
  let riskScore = 0.05;

  const addContribution = (feature: string, delta: number, reason: string): void => {
    riskScore += delta;
    riskFactors.push(feature);
    riskContributions.push({ feature, delta, reason });
  };

  const hasRestrictedValid = state.findingSummaries.some(
    (f) => f.sensitivity === 'restricted' && f.validationStatus === 'valid',
  );
  const hasActionable = state.findingSummaries.some(
    (f) => f.confidenceTier === 'confirmed' || f.confidenceTier === 'probable',
  );
  const hasProbableInvalid = state.findingSummaries.some(
    (f) => f.validationStatus === 'invalid' && f.confidenceTier === 'probable',
  );
  const hasPossibleOnlyInvalid =
    !hasActionable &&
    !hasProbableInvalid &&
    state.findingSummaries.some(
      (f) => f.validationStatus === 'invalid' && f.confidenceTier === 'possible',
    );
  const hasObfuscationFinding = state.obfuscationDetected && state.findingSummaries.length > 0;

  if (hasRestrictedValid) {
    addContribution(
      'restricted_identifier_valid',
      0.9,
      'Format/checksum-validated restricted identifier present (hard policy independent).',
    );
  }
  if (hasObfuscationFinding) {
    addContribution(
      'evasion_signal_with_finding',
      0.5,
      'Suspicious evasion signal co-occurs with a detected identifier.',
    );
  }
  if (hasActionable) {
    addContribution(
      'actionable_pii_present',
      0.25,
      'Confirmed or probable actionable PII detected.',
    );
  }
  if (hasProbableInvalid) {
    addContribution(
      'probable_invalid_checksum',
      0.2,
      'Context-cued identifier failed checksum validation (likely typo or partial PII).',
    );
  } else if (hasPossibleOnlyInvalid) {
    riskContributions.push({
      feature: 'possible_ambiguous_candidate',
      delta: 0.05,
      reason:
        'Weak uncued candidate (e.g. invoice/order digits); informational only and below redaction threshold.',
    });
    riskScore += 0.05;
  }

  // Separate consent states: never treat missing consent or legal-obligation purposes
  // as a universal violation when no actionable/evasive PII is present.
  if (consentStatus === 'not_required') {
    riskContributions.push({
      feature: 'consent_not_required',
      delta: 0,
      reason: 'Registered purpose configuration does not require consent.',
    });
  } else if (
    (consentStatus === 'withdrawn' || consentStatus === 'expired') &&
    consentRequired &&
    (hasActionable || hasObfuscationFinding)
  ) {
    addContribution(
      'consent_withdrawn_or_expired',
      0.2,
      `Consent is ${consentStatus} for a consent-required purpose with actionable/evasive data.`,
    );
  } else if (
    consentStatus === 'missing' &&
    consent.consentRequiredForPurpose === true &&
    hasActionable
  ) {
    addContribution(
      'consent_missing_unverified',
      0.15,
      'Consent record is missing for a purpose explicitly configured to require consent.',
    );
  }

  riskScore = Math.min(1, Math.round(riskScore * 100) / 100);

  const riskLevel =
    riskScore >= 0.85
      ? 'critical'
      : riskScore >= 0.55
        ? 'high'
        : riskScore >= 0.3
          ? 'medium'
          : 'low';

  const suggested: DecisionLevel =
    riskLevel === 'critical'
      ? 'BLOCK'
      : riskLevel === 'high'
        ? 'REQUIRE_HUMAN_APPROVAL'
        : riskLevel === 'medium'
          ? 'ALLOW_REDACTED'
          : 'ALLOW_UNMODIFIED';

  return {
    agentId: 'risk_assessor',
    riskScore,
    riskLevel,
    riskFactors,
    riskContributions,
    recommendedDecision: maxRestriction(state.baseDecision, [suggested]),
  };
}
