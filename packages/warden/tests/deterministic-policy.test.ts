import { describe, expect, it } from 'vitest';
import { computeGstinCheckDigit, computeVerhoeffCheckDigit, inspectText } from '@vajra/pii-engine';
import {
  evaluateDeterministicPolicy,
  evaluateOutputPolicy,
  PHASE2_POLICY_VERSION,
} from '@vajra/warden';

const SYNTH_PAN = 'ABCPZ1234K';
const SYNTH_AADHAAR_BODY = '23456789012';
const SYNTH_AADHAAR = `${SYNTH_AADHAAR_BODY}${computeVerhoeffCheckDigit(SYNTH_AADHAAR_BODY)}`;
const SYNTH_GSTIN_PREFIX = `27${SYNTH_PAN}1Z`;
const SYNTH_GSTIN = `${SYNTH_GSTIN_PREFIX}${computeGstinCheckDigit(SYNTH_GSTIN_PREFIX)}`;

function evalSingle(content: string) {
  const req = {
    model: 'synthetic-model-v1',
    messages: [{ role: 'user' as const, content }],
  };
  return evaluateDeterministicPolicy(req, [inspectText(content)]);
}

describe('@vajra/warden Phase 2 deterministic PII policy', () => {
  it('allows clean text on deterministic_fast_path', () => {
    const decision = evalSingle('Explain row-level security in PostgreSQL.');
    expect(decision.policyVersion).toBe(PHASE2_POLICY_VERSION);
    expect(decision.decision).toBe('ALLOW_UNMODIFIED');
    expect(decision.route).toBe('deterministic_fast_path');
    expect(decision.ruleIds).toEqual([]);
  });

  it('blocks valid Aadhaar-like IDs and wins over lower-severity findings', () => {
    const decision = evalSingle(`PAN ${SYNTH_PAN} and UID ${SYNTH_AADHAAR}`);
    expect(decision.decision).toBe('BLOCK');
    expect(decision.ruleIds).toContain('VAJRA-P2-BLOCK-AADHAAR-001');
  });

  it('redacts valid high-sensitivity PII and bank accounts', () => {
    const decision = evalSingle(`GSTIN ${SYNTH_GSTIN}, khata no: 12345678901234`);
    expect(decision.decision).toBe('ALLOW_REDACTED');
    expect(decision.ruleIds).toContain('VAJRA-P2-REDACT-HIGH-001');
    expect(decision.ruleIds).toContain('VAJRA-P2-REDACT-BANK-001');
  });

  it('escalates obfuscated PII to REQUIRE_HUMAN_APPROVAL on agentic_analysis', () => {
    const obfuscated = Array.from(SYNTH_PAN).join('\u200B');
    const decision = evalSingle(`Check ${obfuscated}`);
    expect(decision.decision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(decision.route).toBe('agentic_analysis');
    expect(decision.ruleIds).toContain('VAJRA-P2-OBFUSCATION-001');
  });

  it('never sends ambiguous invalid-checksum format matches down deterministic_fast_path', () => {
    const decision = evalSingle('Invoice 202612219999 confirmed.');
    expect(decision.route).toBe('agentic_analysis');
    expect(decision.ruleIds).toContain('VAJRA-P2-AMBIGUOUS-INVALID-001');
    expect(decision.decision).toBe('ALLOW_UNMODIFIED');
  });

  it('blocks valid Aadhaar and masks other valid PII in outbound response DLP', () => {
    expect(evaluateOutputPolicy(inspectText('Clean response')).action).toBe('allow');
    expect(evaluateOutputPolicy(inspectText(`Echo ${SYNTH_AADHAAR}`)).action).toBe('block');
    const panOut = evaluateOutputPolicy(inspectText(`Echo ${SYNTH_PAN}`));
    expect(panOut.action).toBe('mask');
    if (panOut.action === 'mask') {
      expect(panOut.findings).toHaveLength(1);
    }
  });
});
