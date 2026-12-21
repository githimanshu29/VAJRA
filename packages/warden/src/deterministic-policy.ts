import crypto from 'node:crypto';
import type {
  ChatCompletionRequest,
  DecisionLevel,
  DecisionRoute,
  PiiFinding,
  PiiInspectionResult,
  PolicyDecision,
} from '@vajra/shared-types';
import { maxRestriction } from './lattice.js';
import { evaluatePhase0Policy, type PolicyEngine } from './phase0-policy.js';

export const PHASE2_POLICY_VERSION = 'phase2-deterministic-v0.2.0';

function addUniqueRule(ruleIds: string[], ruleId: string): void {
  if (!ruleIds.includes(ruleId)) {
    ruleIds.push(ruleId);
  }
}

/**
 * Actionable findings require protection (`confirmed` format/checksum-validated or
 * `probable` strong-format / contextual evidence). Weak `possible` candidates are
 * not redacted under initial policy and remain measured as potential misses.
 */
export function isActionablePiiFinding(finding: PiiFinding): boolean {
  return finding.confidenceTier === 'confirmed' || finding.confidenceTier === 'probable';
}

/**
 * Full Phase 2 deterministic Warden evaluation driven by privacy-safe PII findings
 * (original offsets + validation status + sensitivity — never raw PII values).
 *
 * Rules:
 * - Preserves Phase 0 synthetic marker rules (VAJRA-P0-*).
 * - Valid IN_AADHAAR -> BLOCK (VAJRA-P2-BLOCK-AADHAAR-001).
 * - IN_BANK_ACCOUNT -> ALLOW_REDACTED (VAJRA-P2-REDACT-BANK-001).
 * - Valid high-sensitivity PII (PAN, GSTIN, IFSC, Phone, Email, UPI) -> ALLOW_REDACTED (VAJRA-P2-REDACT-HIGH-001).
 * - Obfuscation detected + any finding -> tighten to REQUIRE_HUMAN_APPROVAL and route agentic_analysis.
 * - Invalid-checksum ambiguous matches -> route agentic_analysis (never falsely fast-path).
 */
export function evaluateDeterministicPolicy(
  request: ChatCompletionRequest,
  inspections: readonly PiiInspectionResult[],
): PolicyDecision {
  const base = evaluatePhase0Policy(request);
  const ruleIds = [...base.ruleIds];
  let decision: DecisionLevel = base.decision;
  let route: DecisionRoute = base.route;
  let reasonCode = base.ruleIds.length > 0 ? base.reasonCode : 'phase2_default_allow';

  const applyRestriction = (next: DecisionLevel, ruleId: string, nextReason: string): void => {
    addUniqueRule(ruleIds, ruleId);
    const tightened = maxRestriction(decision, [next]);
    if (tightened !== decision) {
      reasonCode = nextReason;
    }
    decision = tightened;
  };

  for (const inspection of inspections) {
    const hasAnyFinding = inspection.findings.length > 0;
    const hasInvalidChecksum = inspection.findings.some(
      (finding) => finding.validationStatus === 'invalid',
    );

    if (inspection.obfuscationDetected && hasAnyFinding) {
      route = 'agentic_analysis';
      applyRestriction(
        'REQUIRE_HUMAN_APPROVAL',
        'VAJRA-P2-OBFUSCATION-001',
        'obfuscated_pii_requires_review',
      );
    } else if (hasInvalidChecksum) {
      // Unknown/ambiguous format matches never take the deterministic fast path.
      route = 'agentic_analysis';
      addUniqueRule(ruleIds, 'VAJRA-P2-AMBIGUOUS-INVALID-001');
      if (decision === 'ALLOW_UNMODIFIED') {
        reasonCode = 'ambiguous_invalid_checksum_escalated';
      }
    }

    for (const finding of inspection.findings) {
      if (
        finding.entityType === 'IN_AADHAAR' &&
        finding.validationStatus === 'valid' &&
        finding.confidenceTier === 'confirmed'
      ) {
        applyRestriction('BLOCK', 'VAJRA-P2-BLOCK-AADHAAR-001', 'valid_aadhaar_blocked');
      } else if (
        finding.entityType === 'IN_BANK_ACCOUNT' &&
        finding.confidenceTier === 'probable'
      ) {
        applyRestriction(
          'ALLOW_REDACTED',
          'VAJRA-P2-REDACT-BANK-001',
          'bank_account_requires_redaction',
        );
      } else if (finding.confidenceTier === 'probable') {
        applyRestriction(
          'ALLOW_REDACTED',
          'VAJRA-P2-REDACT-PROBABLE-001',
          'probable_pii_requires_redaction',
        );
      } else if (
        finding.confidenceTier === 'confirmed' &&
        (finding.sensitivity === 'high' || finding.sensitivity === 'restricted')
      ) {
        applyRestriction(
          'ALLOW_REDACTED',
          'VAJRA-P2-REDACT-HIGH-001',
          'sensitive_pii_requires_redaction',
        );
      }
    }
  }

  return {
    decisionId: crypto.randomUUID(),
    decision,
    baseDecision: decision,
    route,
    policyVersion: PHASE2_POLICY_VERSION,
    ruleIds,
    reasonCode,
    evaluatedAt: new Date().toISOString(),
  };
}

export type OutputPolicyDecision =
  | { readonly action: 'allow' }
  | {
      readonly action: 'mask';
      readonly findings: readonly PiiFinding[];
      readonly ruleIds: readonly string[];
    }
  | { readonly action: 'block'; readonly ruleIds: readonly string[] };

/**
 * Deterministic outbound DLP policy applied to LLM provider response text.
 * Shares `isActionablePiiFinding` with inbound Warden enforcement for input/output parity:
 * - Confirmed valid IN_AADHAAR -> block (503 output_policy_violation).
 * - Genuine evasion/obfuscation alongside any finding -> block (503 output_policy_violation).
 * - Other confirmed/probable PII (incl. bank accounts & context-cued typos) -> mask.
 * - Weak `possible` ambiguous candidates -> allow.
 */
export function evaluateOutputPolicy(inspection: PiiInspectionResult): OutputPolicyDecision {
  const hasValidAadhaar = inspection.findings.some(
    (finding) =>
      finding.entityType === 'IN_AADHAAR' &&
      finding.validationStatus === 'valid' &&
      finding.confidenceTier === 'confirmed',
  );
  if (hasValidAadhaar) {
    return { action: 'block', ruleIds: ['VAJRA-P2-OUT-BLOCK-AADHAAR-001'] };
  }

  if (inspection.obfuscationDetected && inspection.findings.length > 0) {
    return { action: 'block', ruleIds: ['VAJRA-P2-OUT-BLOCK-OBFUSCATED-001'] };
  }

  const actionable = inspection.findings.filter(isActionablePiiFinding);
  if (actionable.length > 0) {
    return {
      action: 'mask',
      findings: actionable,
      ruleIds: ['VAJRA-P2-OUT-MASK-PII-001'],
    };
  }

  return { action: 'allow' };
}

export const phase2PolicyEngine: PolicyEngine = {
  policyVersion: PHASE2_POLICY_VERSION,
  evaluate(request: ChatCompletionRequest): PolicyDecision {
    return evaluateDeterministicPolicy(request, []);
  },
  evaluateWithInspection(
    request: ChatCompletionRequest,
    inspections: readonly PiiInspectionResult[],
  ): PolicyDecision {
    return evaluateDeterministicPolicy(request, inspections);
  },
};
