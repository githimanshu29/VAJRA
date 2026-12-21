import { describe, expect, it } from 'vitest';
import { computeVerhoeffCheckDigit, inspectText } from '@vajra/pii-engine';
import type { PiiFinding } from '@vajra/shared-types';
import { InvalidRedactionPlanError, redactChatMessages, redactText } from '@vajra/vault';

const SYNTH_PAN = 'ABCPZ1234K';
const SYNTH_AADHAAR_BODY = '23456789012';
const SYNTH_AADHAAR = `${SYNTH_AADHAAR_BODY}${computeVerhoeffCheckDigit(SYNTH_AADHAAR_BODY)}`;

function makeFinding(start: number, end: number): PiiFinding {
  return {
    entityType: 'IN_PAN',
    start,
    end,
    confidence: 0.95,
    detectorId: 'test',
    detectorVersion: '0.1.0',
    validationStatus: 'valid',
    sensitivity: 'high',
    viewId: 'raw',
  };
}

describe('@vajra/vault redactor', () => {
  it('masks detected PII (including emoji offsets and zero-width obfuscation) preserving surrounding text', () => {
    const obfuscatedPan = Array.from(SYNTH_PAN).join('\u200B');
    const input = `😀 PAN:${obfuscatedPan} and UID:${SYNTH_AADHAAR}!`;
    const inspection = inspectText(input);
    const result = redactText(input, inspection.findings, 'mask');

    expect(result.redactedText).toBe('😀 PAN:[REDACTED_IN_PAN] and UID:[REDACTED_IN_AADHAAR]!');
    expect(result.extractedTokens).toEqual([]);
    expect(result.records).toHaveLength(2);
    expect(JSON.stringify(result.records)).not.toContain(SYNTH_PAN);
    expect(JSON.stringify(result.records)).not.toContain(obfuscatedPan);
    expect(JSON.stringify(result.records)).not.toContain(SYNTH_AADHAAR);
  });

  it('replaces spans with unique opaque tokens in tokenize mode without leaking raw values into metadata', () => {
    const input = `First ${SYNTH_PAN}, second ${SYNTH_PAN}.`;
    const inspection = inspectText(input);
    const result = redactText(input, inspection.findings, 'tokenize');

    expect(result.extractedTokens).toHaveLength(2);
    const t0 = result.extractedTokens[0];
    const t1 = result.extractedTokens[1];
    expect(t0?.token).not.toBe(t1?.token);
    expect(t0?.token).toMatch(/^<<VAJRA_TOK_IN_PAN_[a-f0-9]{16}>>$/);
    expect(result.redactedText).not.toContain(SYNTH_PAN);
    expect(JSON.stringify(result.records)).not.toContain(SYNTH_PAN);
  });

  it('rejects overlapping, inverted, or out-of-bounds finding spans', () => {
    expect(() => redactText('abcdefghij', [makeFinding(0, 5), makeFinding(4, 8)], 'mask')).toThrow(
      InvalidRedactionPlanError,
    );
    expect(() => redactText('abc', [makeFinding(2, 2)], 'mask')).toThrow(InvalidRedactionPlanError);
    expect(() => redactText('abc', [makeFinding(0, 4)], 'mask')).toThrow(InvalidRedactionPlanError);
    expect(() => redactText('abc', [makeFinding(-1, 2)], 'mask')).toThrow(
      InvalidRedactionPlanError,
    );
  });

  it('redacts chat messages cleanly without mutating inputs', () => {
    const messages = [
      { role: 'user' as const, content: 'No PII here' },
      { role: 'user' as const, content: `PAN ${SYNTH_PAN}` },
    ];
    const snapshot = structuredClone(messages);
    const findingsByMsg = messages.map((m) => inspectText(m.content).findings);
    const redacted = redactChatMessages(messages, findingsByMsg, 'mask');

    expect(messages).toEqual(snapshot);
    expect(redacted[0]?.message.content).toBe('No PII here');
    expect(redacted[1]?.message.content).toBe('PAN [REDACTED_IN_PAN]');
    expect(() => redactChatMessages(messages, [], 'mask')).toThrow(InvalidRedactionPlanError);
  });
});
