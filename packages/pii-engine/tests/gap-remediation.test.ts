import { describe, expect, it } from 'vitest';
import { analyzeSpanObfuscation, inspectText, PII_ENGINE_VERSION } from '@vajra/pii-engine';
import { PII_KNOWN_GAP_CASES_V1 } from '../../shieldbench/src/datasets/known-gaps/pii-known-gaps-v1.js';

describe('GAP-PII-003 (non-Devanagari Indic digits) & GAP-PII-001 (partial PAN / Hindi digit words)', () => {
  it('flags mixed ASCII + Bengali/Gujarati/other Indic digit phones as suspicious obfuscation', () => {
    expect(PII_ENGINE_VERSION).toBe('0.6.0');
    const kg003a = PII_KNOWN_GAP_CASES_V1.find((c) => c.id === 'KG-PII-003-A');
    const kg003b = PII_KNOWN_GAP_CASES_V1.find((c) => c.id === 'KG-PII-003-B');
    expect(kg003a).toBeDefined();
    expect(kg003b).toBeDefined();
    if (!kg003a || !kg003b) return;

    const rBen = inspectText(kg003a.text);
    expect(rBen.obfuscationDetected).toBe(true);
    expect(rBen.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);
    expect(rBen.findings[0]?.obfuscation?.mixedDigitScripts).toBe(true);

    const rGuj = inspectText(kg003b.text);
    expect(rGuj.obfuscationDetected).toBe(true);
    expect(rGuj.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);
    expect(rGuj.findings[0]?.obfuscation?.mixedDigitScripts).toBe(true);

    // Additional Indic scripts: Gurmukhi, Oriya, Tamil, Telugu, Kannada, Malayalam.
    const mixedSamples = [
      '9876\u0A6B\u0A6A3210', // Gurmukhi
      '9876\u0B6B\u0B6A3210', // Oriya
      '9876\u0BEB\u0BEA3210', // Tamil
      '9876\u0C6B\u0C6A3210', // Telugu
      '9876\u0CEB\u0CEA3210', // Kannada
      '9876\u0D6B\u0D6A3210', // Malayalam
    ];
    for (const sample of mixedSamples) {
      const res = inspectText(`Call ${sample} now`);
      expect(res.obfuscationDetected).toBe(true);
      expect(res.findings[0]?.entityType).toBe('IN_PHONE');
      expect(res.findings[0]?.obfuscation?.mixedDigitScripts).toBe(true);
      expect(analyzeSpanObfuscation(sample, 0, sample.length).mixedDigitScripts).toBe(true);
    }

    // Two distinct non-ASCII Indic digit scripts inside one number also count as mixed.
    const devPlusBen = '\u096F\u096E\u096D\u096C\u09EB\u09EA\u0969\u0968\u0967\u0966';
    const rTwoIndic = inspectText(`Call ${devPlusBen} now`);
    expect(rTwoIndic.obfuscationDetected).toBe(true);
    expect(rTwoIndic.findings[0]?.obfuscation?.mixedDigitScripts).toBe(true);
  });

  it('keeps pure single-script Bengali and Gujarati phone numbers benign (no false escalation)', () => {
    const pureBengali = '\u09EF\u09EE\u09ED\u09EC\u09EB\u09EA\u09E9\u09E8\u09E7\u09E6';
    const rBen = inspectText(`আমার নম্বর ${pureBengali} আছে`);
    expect(rBen.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);
    expect(rBen.findings[0]?.obfuscation?.mixedDigitScripts).toBe(false);
    expect(rBen.obfuscationDetected).toBe(false);

    const pureGujarati = '\u0AEF\u0AEE\u0AED\u0AEC\u0AEB\u0AEA\u0AE9\u0AE8\u0AE7\u0AE6';
    const rGuj = inspectText(`મારો નંબર ${pureGujarati} છે`);
    expect(rGuj.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);
    expect(rGuj.findings[0]?.obfuscation?.mixedDigitScripts).toBe(false);
    expect(rGuj.obfuscationDetected).toBe(false);

    // Exact lower/upper digit boundary checks for every Indic block (0 and 9).
    const allZero = '\u0966\u09E6\u0A66\u0AE6\u0B66\u0BE6\u0C66\u0CE6\u0D66';
    expect(analyzeSpanObfuscation(allZero, 0, allZero.length).mixedDigitScripts).toBe(true);
    const allNine = '\u096F\u09EF\u0A6F\u0AEF\u0B6F\u0BEF\u0C6F\u0CEF\u0D6F';
    expect(analyzeSpanObfuscation(allNine, 0, allNine.length).mixedDigitScripts).toBe(true);
  });

  it('detects cued partial spoken PAN fragments and Hindi/Hinglish transliterated digit words without prose FPs', () => {
    const kg001b = PII_KNOWN_GAP_CASES_V1.find((c) => c.id === 'KG-PII-001-B');
    expect(kg001b).toBeDefined();
    if (!kg001b) return;

    const rPan = inspectText(kg001b.text);
    expect(rPan.findings).toHaveLength(1);
    expect(rPan.findings[0]).toMatchObject({
      entityType: 'IN_PAN',
      confidenceTier: 'probable',
      detectorId: 'vajra.words.in_pan_partial',
      detectorVersion: '0.6.0',
    });
    expect(kg001b.text.slice(rPan.findings[0]?.start ?? 0, rPan.findings[0]?.end ?? 0)).toBe(
      'one two three four F',
    );

    const rHindiPhone = inspectText(
      'Mera number nau aath saat chhe paanch char teen do ek shunya hai',
    );
    expect(rHindiPhone.findings).toHaveLength(1);
    expect(rHindiPhone.findings[0]).toMatchObject({
      entityType: 'IN_PHONE',
      confidenceTier: 'probable',
      detectorId: 'vajra.words.in_phone',
    });

    const rHindiPanPartial = inspectText('PAN last four ek do teen char F');
    expect(rHindiPanPartial.findings).toHaveLength(1);
    expect(rHindiPanPartial.findings[0]).toMatchObject({
      entityType: 'IN_PAN',
      confidenceTier: 'probable',
      detectorId: 'vajra.words.in_pan_partial',
    });

    // Negative controls: no PAN cue or English verb "do" must NOT match.
    expect(inspectText('Please do one two three four tasks today').findings).toEqual([]);
    expect(inspectText('Call me at nine eight seven six to review the notes').findings).toEqual([]);
    expect(inspectText('Order reference 123456 is ready for pickup').findings).toEqual([]);
  });
});
