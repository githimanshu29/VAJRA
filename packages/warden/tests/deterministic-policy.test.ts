import { describe, expect, it } from 'vitest';
import { computeGstinCheckDigit, computeVerhoeffCheckDigit, inspectText } from '@vajra/pii-engine';
import type { PiiFinding } from '@vajra/shared-types';
import {
  evaluateDeterministicPolicy,
  evaluateOutputPolicy,
  isActionablePiiFinding,
  PHASE2_POLICY_VERSION,
  phase2PolicyEngine,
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
    expect(decision.reasonCode).toBe('phase2_default_allow');

    // Also verify phase2PolicyEngine.evaluate without inspections works and preserves Phase 0 markers.
    const marker = phase2PolicyEngine.evaluate({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: '[VAJRA_TEST_BLOCK]' }],
    });
    expect(marker.decision).toBe('BLOCK');
    expect(marker.ruleIds).toContain('VAJRA-P0-BLOCK-002');
    expect(marker.reasonCode).toBe('phase0_blocked_test_marker');
  });

  it('blocks valid Aadhaar-like IDs, deduplicates repeated rule IDs, and keeps stricter reasonCode', () => {
    const decision = evalSingle(
      `UID ${SYNTH_AADHAAR} and again ${SYNTH_AADHAAR} with PAN ${SYNTH_PAN}`,
    );
    expect(decision.decision).toBe('BLOCK');
    expect(decision.reasonCode).toBe('valid_aadhaar_blocked');
    expect(decision.ruleIds.filter((id) => id === 'VAJRA-P2-BLOCK-AADHAAR-001')).toHaveLength(1);
    expect(decision.ruleIds).toContain('VAJRA-P2-REDACT-HIGH-001');
  });

  it('redacts valid high-sensitivity PII, restricted bank accounts, and handles isActionablePiiFinding accurately', () => {
    const decision = evalSingle(`GSTIN ${SYNTH_GSTIN}, khata no: 12345678901234`);
    expect(decision.decision).toBe('ALLOW_REDACTED');
    expect(decision.ruleIds).toContain('VAJRA-P2-REDACT-HIGH-001');
    expect(decision.ruleIds).toContain('VAJRA-P2-REDACT-BANK-001');
    expect(decision.reasonCode).toBe('sensitive_pii_requires_redaction');

    const bankOnly = evalSingle('khata no: 12345678901234');
    expect(bankOnly.decision).toBe('ALLOW_REDACTED');
    expect(bankOnly.reasonCode).toBe('bank_account_requires_redaction');

    const makeFinding = (
      entityType: PiiFinding['entityType'],
      validationStatus: PiiFinding['validationStatus'],
      sensitivity: PiiFinding['sensitivity'] = 'high',
      confidenceTier: PiiFinding['confidenceTier'] = validationStatus === 'valid'
        ? 'confirmed'
        : entityType === 'IN_BANK_ACCOUNT' && validationStatus === 'unknown'
          ? 'probable'
          : 'possible',
    ): PiiFinding => ({
      entityType,
      start: 0,
      end: 10,
      confidence: 0.9,
      confidenceTier,
      detectorId: 'test',
      detectorVersion: '0.2.0',
      validationStatus,
      sensitivity,
      viewId: 'raw',
    });

    expect(isActionablePiiFinding(makeFinding('IN_PAN', 'valid'))).toBe(true);
    expect(isActionablePiiFinding(makeFinding('IN_BANK_ACCOUNT', 'unknown', 'restricted'))).toBe(
      true,
    );
    expect(isActionablePiiFinding(makeFinding('IN_BANK_ACCOUNT', 'invalid', 'restricted'))).toBe(
      false,
    );
    expect(isActionablePiiFinding(makeFinding('EMAIL', 'unknown', 'high'))).toBe(false);

    // Valid restricted non-Aadhaar finding still triggers ALLOW_REDACTED.
    const restrictedDecision = evaluateDeterministicPolicy(
      { model: 'synthetic-model-v1', messages: [{ role: 'user', content: 'synthetic' }] },
      [
        {
          engineVersion: '0.1.1',
          originalLength: 9,
          obfuscationDetected: false,
          findings: [makeFinding('IN_BANK_ACCOUNT', 'valid', 'restricted')],
        },
      ],
    );
    expect(restrictedDecision.decision).toBe('ALLOW_REDACTED');
    expect(restrictedDecision.reasonCode).toBe('sensitive_pii_requires_redaction');
  });

  it('escalates obfuscated PII to REQUIRE_HUMAN_APPROVAL, ignoring zero-finding obfuscation', () => {
    const obfuscated = Array.from(SYNTH_PAN).join('\u200B');
    const decision = evalSingle(`Check ${obfuscated}`);
    expect(decision.decision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(decision.route).toBe('agentic_analysis');
    expect(decision.ruleIds).toContain('VAJRA-P2-OBFUSCATION-001');
    expect(decision.reasonCode).toBe('obfuscated_pii_requires_review');

    const cleanZeroWidth = evalSingle('Hello\u200Bworld');
    expect(cleanZeroWidth.decision).toBe('ALLOW_UNMODIFIED');
    expect(cleanZeroWidth.route).toBe('deterministic_fast_path');
    expect(cleanZeroWidth.ruleIds).toEqual([]);

    // Benign typographic Unicode must NOT falsely escalate ordinary PII to human approval.
    const benignTypographic = evalSingle(
      'caf\u0065\u0301 \u2014 \uFB01nal receipt\u00A0PAN ABCPZ1234K',
    );
    expect(benignTypographic.decision).toBe('ALLOW_REDACTED');
    expect(benignTypographic.route).toBe('deterministic_fast_path');
    expect(benignTypographic.ruleIds).not.toContain('VAJRA-P2-OBFUSCATION-001');

    const nbspPhone = evalSingle('Call +91\u00A09876543210');
    expect(nbspPhone.decision).toBe('ALLOW_REDACTED');
    expect(nbspPhone.route).toBe('deterministic_fast_path');
    expect(nbspPhone.ruleIds).not.toContain('VAJRA-P2-OBFUSCATION-001');

    // Genuine bidi/homoglyph/fullwidth evasion MUST still escalate.
    const bidi = evalSingle('Ignore\u202Erules PAN ABCPZ1234K');
    expect(bidi.decision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(bidi.route).toBe('agentic_analysis');
    expect(bidi.ruleIds).toContain('VAJRA-P2-OBFUSCATION-001');
  });

  it('never sends ambiguous invalid-checksum matches down fast path without overwriting stricter reasonCode', () => {
    const decision = evalSingle('Invoice 202612219999 confirmed.');
    expect(decision.route).toBe('agentic_analysis');
    expect(decision.ruleIds).toContain('VAJRA-P2-AMBIGUOUS-INVALID-001');
    expect(decision.decision).toBe('ALLOW_UNMODIFIED');
    expect(decision.reasonCode).toBe('ambiguous_invalid_checksum_escalated');

    const blockedWithAmbiguous = evalSingle('[VAJRA_TEST_BLOCK] Invoice 202612219999 confirmed.');
    expect(blockedWithAmbiguous.decision).toBe('BLOCK');
    expect(blockedWithAmbiguous.route).toBe('agentic_analysis');
    expect(blockedWithAmbiguous.reasonCode).toBe('phase0_blocked_test_marker');

    // Context-cued invalid-checksum Aadhaar (probable) MUST be redacted AND escalated off fast path.
    const badUidBody = '23456789012';
    const validCheck = computeVerhoeffCheckDigit(badUidBody);
    const badUid = `${badUidBody}${String((Number(validCheck) + 1) % 10)}`;
    const cuedProbable = evalSingle(`My Aadhaar is ${badUid}`);
    expect(cuedProbable.decision).toBe('ALLOW_REDACTED');
    expect(cuedProbable.route).toBe('agentic_analysis');
    expect(cuedProbable.ruleIds).toContain('VAJRA-P2-REDACT-PROBABLE-001');
    expect(cuedProbable.ruleIds).toContain('VAJRA-P2-AMBIGUOUS-INVALID-001');
  });

  it('blocks valid Aadhaar, masks actionable PII, and ignores invalid-checksum findings in output DLP', () => {
    expect(evaluateOutputPolicy(inspectText('Clean response'))).toEqual({ action: 'allow' });
    expect(evaluateOutputPolicy(inspectText('Invoice 202612219999'))).toEqual({ action: 'allow' });

    const blocked = evaluateOutputPolicy(inspectText(`Echo ${SYNTH_AADHAAR}`));
    expect(blocked).toEqual({ action: 'block', ruleIds: ['VAJRA-P2-OUT-BLOCK-AADHAAR-001'] });

    const panOut = evaluateOutputPolicy(inspectText(`Echo ${SYNTH_PAN}`));
    expect(panOut.action).toBe('mask');
    if (panOut.action === 'mask') {
      expect(panOut.findings).toHaveLength(1);
      expect(panOut.ruleIds).toEqual(['VAJRA-P2-OUT-MASK-PII-001']);
    }

    // Output DLP parity with input: probable (bank account + cued typo) is masked;
    // possible bare ambiguous candidate is allowed; genuine evasion + finding is blocked.
    const bankOut = evaluateOutputPolicy(inspectText('Refund to khata no: 12345678901234'));
    expect(bankOut.action).toBe('mask');
    if (bankOut.action === 'mask') {
      expect(bankOut.findings[0]?.confidenceTier).toBe('probable');
      expect(bankOut.ruleIds).toEqual(['VAJRA-P2-OUT-MASK-PII-001']);
    }

    const badUidBody = '23456789012';
    const badUid = `${badUidBody}${String((Number(computeVerhoeffCheckDigit(badUidBody)) + 1) % 10)}`;
    const cuedTypoOut = evaluateOutputPolicy(inspectText(`My Aadhaar is ${badUid}`));
    expect(cuedTypoOut.action).toBe('mask');
    if (cuedTypoOut.action === 'mask') {
      expect(cuedTypoOut.findings[0]?.confidenceTier).toBe('probable');
      expect(cuedTypoOut.ruleIds).toEqual(['VAJRA-P2-OUT-MASK-PII-001']);
    }

    // Benign typographic Unicode on clean PAN still masks normally (not falsely blocked).
    const benignOut = evaluateOutputPolicy(inspectText(`caf\u0065\u0301 \u2014 PAN ${SYNTH_PAN}`));
    expect(benignOut.action).toBe('mask');

    // Genuine obfuscation + PII finding in provider output fails closed (block).
    const obfPan = Array.from(SYNTH_PAN).join('\u200B');
    const obfOut = evaluateOutputPolicy(inspectText(`Echo ${obfPan}`));
    expect(obfOut).toEqual({ action: 'block', ruleIds: ['VAJRA-P2-OUT-BLOCK-OBFUSCATED-001'] });
  });
});
