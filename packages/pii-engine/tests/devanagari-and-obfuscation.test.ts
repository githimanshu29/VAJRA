import { describe, expect, it } from 'vitest';
import { inspectText } from '@vajra/pii-engine';
import { redactText } from '@vajra/vault';
import { evaluateDeterministicPolicy } from '@vajra/warden';

describe('Task 1: Devanagari digits and per-finding obfuscation signals', () => {
  it('detects and redacts native Devanagari phone without false human-approval escalation', () => {
    const input = 'मेरा नंबर ९८७६५४३२१० है';
    const inspection = inspectText(input);
    const phone = inspection.findings.find((f) => f.entityType === 'IN_PHONE');

    expect(phone).toBeDefined();
    expect(phone?.validationStatus).toBe('valid');
    expect(input.slice(phone?.start ?? 0, phone?.end ?? 0)).toBe('९८७६५४३२१०');
    expect(phone?.obfuscation).toEqual({
      zeroWidthCharacter: false,
      bidiControl: false,
      mixedScript: false,
      mixedDigitScripts: false,
      homoglyphDetected: false,
      fullwidthNormalization: false,
    });
    expect(inspection.obfuscationDetected).toBe(false);

    const decision = evaluateDeterministicPolicy(
      { model: 'synthetic-model-v1', messages: [{ role: 'user', content: input }] },
      [inspection],
    );
    expect(decision.decision).toBe('ALLOW_REDACTED');
    expect(decision.route).toBe('deterministic_fast_path');
    expect(decision.ruleIds).not.toContain('VAJRA-P2-OBFUSCATION-001');

    const redacted = redactText(input, inspection.findings, 'mask');
    expect(redacted.redactedText).toBe('मेरा नंबर [REDACTED_IN_PHONE] है');
  });

  it('keeps ellipsis, trademark, ligature, ASCII, and fullwidth-only inputs non-escalating', () => {
    for (const [text, entityType] of [
      ['Call 9876543210 now.', 'IN_PHONE'],
      ['Wait… 9876543210 please.', 'IN_PHONE'],
      ['Brand™ support@example.test', 'EMAIL'],
      ['ﬁnal note PAN ABCPZ1234K', 'IN_PAN'],
    ] as const) {
      const inspection = inspectText(text);
      const finding = inspection.findings.find((f) => f.entityType === entityType);
      expect(finding).toBeDefined();
      expect(inspection.obfuscationDetected).toBe(false);
      expect(finding?.obfuscation).toEqual({
        zeroWidthCharacter: false,
        bidiControl: false,
        mixedScript: false,
        mixedDigitScripts: false,
        homoglyphDetected: false,
        fullwidthNormalization: false,
      });
    }

    // Fullwidth PAN records lower-severity signal without forcing human approval.
    const fullwidth = inspectText(
      'PAN \uFF21\uFF22\uFF23\uFF30\uFF3A\uFF11\uFF12\uFF13\uFF14\uFF2B',
    );
    const fwPan = fullwidth.findings.find((f) => f.entityType === 'IN_PAN');
    expect(fwPan?.obfuscation?.fullwidthNormalization).toBe(true);
    expect(fullwidth.obfuscationDetected).toBe(false);
    const fwDecision = evaluateDeterministicPolicy(
      { model: 'synthetic-model-v1', messages: [{ role: 'user', content: 'fw' }] },
      [fullwidth],
    );
    expect(fwDecision.decision).toBe('ALLOW_REDACTED');
    expect(fwDecision.route).toBe('deterministic_fast_path');
  });

  it('flags zero-width, mixed-script homoglyph, mixed digit-script, and bidi controls per finding', () => {
    const zw = inspectText('Check A\u200BBCPZ1234K');
    expect(zw.obfuscationDetected).toBe(true);
    expect(zw.findings[0]?.obfuscation?.zeroWidthCharacter).toBe(true);

    const mixedScript = inspectText('Card \u0410\u0412\u0421PZ1234K');
    expect(mixedScript.obfuscationDetected).toBe(true);
    expect(mixedScript.findings[0]?.obfuscation?.mixedScript).toBe(true);
    expect(mixedScript.findings[0]?.obfuscation?.homoglyphDetected).toBe(true);

    const mixedDigits = inspectText('Phone 9876५४3210');
    expect(mixedDigits.obfuscationDetected).toBe(true);
    expect(mixedDigits.findings[0]?.obfuscation?.mixedDigitScripts).toBe(true);

    const bidi = inspectText('PAN A\u202EBCPZ1234K');
    expect(bidi.obfuscationDetected).toBe(true);
    expect(bidi.findings[0]?.obfuscation?.bidiControl).toBe(true);
  });

  it('passes positive and negative metamorphic invariants on script & punctuation transforms', () => {
    const ascii = inspectText('Contact 9876543210 today.');
    const devanagari = inspectText('Contact ९८७६५४३२१० today.');
    expect(ascii.findings[0]?.entityType).toBe('IN_PHONE');
    expect(devanagari.findings[0]?.entityType).toBe('IN_PHONE');
    expect(ascii.obfuscationDetected).toBe(false);
    expect(devanagari.obfuscationDetected).toBe(false);

    const ellipsisWrapped = inspectText('Note… 9876543210… end.');
    expect(ellipsisWrapped.obfuscationDetected).toBe(false);
    expect(ellipsisWrapped.findings[0]?.entityType).toBe('IN_PHONE');

    const zwWrapped = inspectText('Contact 98765\u200B43210 today.');
    expect(zwWrapped.obfuscationDetected).toBe(true);
    expect(zwWrapped.findings[0]?.obfuscation?.zeroWidthCharacter).toBe(true);
  });
});
