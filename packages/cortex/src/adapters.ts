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

export interface CortexAgentCallResult {
  readonly output: unknown;
  readonly tokensUsed: number;
}

export interface CortexAdapterContext {
  readonly state: CortexSanitizedState;
  readonly toolGateway: CortexToolGateway;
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
export function createDeterministicCortexAdapter(): CortexModelAdapter {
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
        tokensUsed: 64,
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
        tokensUsed: 96,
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
      let hasActiveConsent = state.consentSummary.hasActiveConsent;
      if (state.registeredPurpose !== null && state.dataPrincipalRef !== null) {
        const consentRes = await toolGateway.invoke('risk_assessor', 'consent_lookup', {
          purpose: state.registeredPurpose,
        });
        if (consentRes.ok) {
          const parsed = consentLookupToolOutputSchema.safeParse(consentRes.data);
          if (parsed.success) {
            hasActiveConsent = parsed.data.hasActiveConsent;
          }
        }
      }

      const riskFactors: string[] = [];
      let riskScore = 0.05;
      const hasRestrictedValid = state.findingSummaries.some(
        (f) => f.sensitivity === 'restricted' && f.validationStatus === 'valid',
      );
      const hasActionable = state.findingSummaries.some(
        (f) => f.confidenceTier === 'confirmed' || f.confidenceTier === 'probable',
      );
      const hasInvalid = state.findingSummaries.some((f) => f.validationStatus === 'invalid');

      if (hasRestrictedValid) {
        riskScore += 0.9;
        riskFactors.push('restricted_identifier_valid');
      }
      if (state.obfuscationDetected && state.findingSummaries.length > 0) {
        riskScore += 0.5;
        riskFactors.push('evasion_signal_with_finding');
      }
      if (hasActionable) {
        riskScore += 0.25;
        riskFactors.push('actionable_pii_present');
      }
      if (hasInvalid) {
        riskScore += 0.2;
        riskFactors.push('ambiguous_invalid_checksum');
      }
      if (hasActiveConsent === false) {
        riskScore += 0.2;
        riskFactors.push('consent_not_active');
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
        tokensUsed: 80,
        output: {
          agentId: 'risk_assessor',
          riskScore,
          riskLevel,
          riskFactors,
          recommendedDecision: maxRestriction(state.baseDecision, [suggested]),
        },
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
        tokensUsed: 64,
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
