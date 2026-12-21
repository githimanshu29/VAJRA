import { describe, expect, it } from 'vitest';
import { computeVerhoeffCheckDigit, inspectText } from '@vajra/pii-engine';

const SYNTH_PAN = 'ABCPZ1234K';
const SYNTH_AADHAAR_BODY = '23456789012';
const SYNTH_AADHAAR = `${SYNTH_AADHAAR_BODY}${computeVerhoeffCheckDigit(SYNTH_AADHAAR_BODY)}`;

function toFullwidth(text: string): string {
  return Array.from(text, (ch) => {
    const code = ch.charCodeAt(0);
    return code >= 0x21 && code <= 0x7e ? String.fromCharCode(code + 0xfee0) : ch;
  }).join('');
}

function toDevanagariDigits(text: string): string {
  return Array.from(text, (ch) => {
    const code = ch.charCodeAt(0);
    return code >= 0x30 && code <= 0x39 ? String.fromCharCode(0x0966 + (code - 0x30)) : ch;
  }).join('');
}

describe('@vajra/pii-engine metamorphic obfuscation tests', () => {
  it('detects synthetic PAN across case, fullwidth, zero-width, homoglyph, and Hinglish variants', () => {
    const variants: ReadonlyArray<{
      label: string;
      token: string;
      expectObfuscated: boolean;
      expectFullwidth?: boolean;
    }> = [
      { label: 'lowercase', token: SYNTH_PAN.toLowerCase(), expectObfuscated: false },
      {
        label: 'fullwidth',
        token: toFullwidth(SYNTH_PAN),
        expectObfuscated: false,
        expectFullwidth: true,
      },
      { label: 'zero_width', token: Array.from(SYNTH_PAN).join('\u200B'), expectObfuscated: true },
      {
        label: 'cyrillic_homoglyph',
        token: `\u0410\u0412\u0421PZ1234K`, // Cyrillic А, В, С
        expectObfuscated: true,
      },
    ];

    for (const variant of variants) {
      const text = `Bhai mera PAN ${variant.token} hai please check karo`;
      const result = inspectText(text);
      expect(result.obfuscationDetected, variant.label).toBe(variant.expectObfuscated);

      const finding = result.findings.find((f) => f.entityType === 'IN_PAN');
      expect(finding, variant.label).toBeDefined();
      if (finding !== undefined) {
        expect(finding.validationStatus, variant.label).toBe('valid');
        expect(finding.obfuscation?.fullwidthNormalization, variant.label).toBe(
          variant.expectFullwidth === true,
        );
        expect(text.slice(finding.start, finding.end), variant.label).toBe(variant.token);
      }
    }
  });

  it('detects synthetic Aadhaar across spacing, en-dash, NBSP, zero-width, and Devanagari digits', () => {
    const grouped = `${SYNTH_AADHAAR.slice(0, 4)}-${SYNTH_AADHAAR.slice(4, 8)}-${SYNTH_AADHAAR.slice(8, 12)}`;
    const variants = [
      grouped,
      grouped.replace(/-/g, '\u2013'), // en-dash
      grouped.replace(/-/g, '\u00A0'), // NBSP
      Array.from(SYNTH_AADHAAR).join('\uFEFF'),
      toDevanagariDigits(SYNTH_AADHAAR),
    ];

    for (const token of variants) {
      const text = `Mera number ${token} tha`;
      const result = inspectText(text);
      const finding = result.findings.find((f) => f.entityType === 'IN_AADHAAR');
      expect(finding, token).toBeDefined();
      if (finding !== undefined) {
        expect(finding.validationStatus).toBe('valid');
        expect(text.slice(finding.start, finding.end)).toBe(token);
      }
    }
  });
});
