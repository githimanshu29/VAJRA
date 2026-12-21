import crypto from 'node:crypto';
import type {
  ChatCompletionRequest,
  DecisionLevel,
  PiiInspectionResult,
  PolicyDecision,
} from '@vajra/shared-types';
import { maxRestriction } from './lattice.js';

export const PHASE0_POLICY_VERSION = 'phase0-stub-v0.1.0';
export const PHASE0_BLOCK_POLICY_TAG = 'phase0_blocked_fixture';
export const PHASE0_BLOCK_MARKER = '[VAJRA_TEST_BLOCK]';
export const PHASE0_REVIEW_MARKER = '[VAJRA_TEST_REVIEW]';

export interface PolicyEngine {
  readonly policyVersion: string;
  evaluate(request: ChatCompletionRequest): PolicyDecision;
  evaluateWithInspection?(
    request: ChatCompletionRequest,
    inspections: readonly PiiInspectionResult[],
  ): PolicyDecision;
}

/**
 * Phase 0 deterministic policy stub ONLY.
 *
 * Purpose: verify the Warden-before-egress enforcement seam (Eval Card EC-0001).
 * It does NOT perform PII detection or legal/DPDP policy analysis — those are
 * introduced in Phase 2 (PII Engine + Vault + full Warden rules) and Phase 3 (Lexicon).
 */
export function evaluatePhase0Policy(request: ChatCompletionRequest): PolicyDecision {
  const ruleIds: string[] = [];
  let baseDecision: DecisionLevel = 'ALLOW_UNMODIFIED';
  let reasonCode = 'phase0_default_allow';

  if (request.metadata?.policyTag === PHASE0_BLOCK_POLICY_TAG) {
    ruleIds.push('VAJRA-P0-BLOCK-001');
    baseDecision = maxRestriction(baseDecision, ['BLOCK']);
    reasonCode = 'phase0_blocked_policy_tag';
  }

  const normalizedBlockMarker = PHASE0_BLOCK_MARKER.toLowerCase();
  const normalizedReviewMarker = PHASE0_REVIEW_MARKER.toLowerCase();

  for (const message of request.messages) {
    const normalizedContent = message.content.normalize('NFKC').toLowerCase();

    if (normalizedContent.includes(normalizedBlockMarker)) {
      if (!ruleIds.includes('VAJRA-P0-BLOCK-002')) {
        ruleIds.push('VAJRA-P0-BLOCK-002');
      }
      baseDecision = maxRestriction(baseDecision, ['BLOCK']);
      reasonCode = 'phase0_blocked_test_marker';
    }

    if (normalizedContent.includes(normalizedReviewMarker)) {
      if (!ruleIds.includes('VAJRA-P0-REVIEW-001')) {
        ruleIds.push('VAJRA-P0-REVIEW-001');
      }
      baseDecision = maxRestriction(baseDecision, ['REQUIRE_HUMAN_APPROVAL']);
      if (baseDecision === 'REQUIRE_HUMAN_APPROVAL') {
        reasonCode = 'phase0_review_test_marker';
      }
    }
  }

  return {
    decisionId: crypto.randomUUID(),
    decision: baseDecision,
    baseDecision,
    route: 'deterministic_fast_path',
    policyVersion: PHASE0_POLICY_VERSION,
    ruleIds,
    reasonCode,
    evaluatedAt: new Date().toISOString(),
  };
}

export const phase0PolicyEngine: PolicyEngine = {
  policyVersion: PHASE0_POLICY_VERSION,
  evaluate: evaluatePhase0Policy,
};
