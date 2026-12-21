import { describe, expect, it } from 'vitest';
import {
  buildInspectionViews,
  computeVerhoeffCheckDigit,
  inspectText,
  mapViewSpanToOriginal,
} from '@vajra/pii-engine';

describe('@vajra/pii-engine offset-mapped normalization', () => {
  it('preserves exact UTF-16 offsets across NFKC expansion, composition, and surrogate pairs', () => {
    const input = 'ﬁ e\u0301 😀 \uFF21\uFF22';
    const { views, obfuscationDetected } = buildInspectionViews(input);
    // Standalone fullwidth / ligature / combining mark is NOT a suspicious evasion signal.
    expect(obfuscationDetected).toBe(false);

    const nfkc = views.find((v) => v.id === 'nfkc');
    expect(nfkc).toBeDefined();
    if (nfkc === undefined) return;

    // 'ﬁ' expands from 1 UTF-16 unit [0,1) to 'fi' (2 units).
    expect(nfkc.text.slice(0, 2)).toBe('fi');
    expect(mapViewSpanToOriginal(nfkc, 0, 2)).toEqual({ start: 0, end: 1 });
    expect(input.slice(0, 1)).toBe('ﬁ');

    // 'e\u0301' composes from 2 units [2,4) into 'é' (1 unit).
    const eAcuteIdx = nfkc.text.indexOf('é');
    expect(eAcuteIdx).toBeGreaterThan(-1);
    const eAcuteSpan = mapViewSpanToOriginal(nfkc, eAcuteIdx, eAcuteIdx + 1);
    expect(input.slice(eAcuteSpan.start, eAcuteSpan.end)).toBe('e\u0301');

    // Fullwidth 'ＡＢ' maps back to exact original UTF-16 offsets after 2-unit emoji.
    const abIdx = nfkc.text.indexOf('AB');
    expect(abIdx).toBeGreaterThan(-1);
    const abSpan = mapViewSpanToOriginal(nfkc, abIdx, abIdx + 2);
    expect(input.slice(abSpan.start, abSpan.end)).toBe('\uFF21\uFF22');
  });

  it('strips zero-width characters while mapping match span across original obfuscated range', () => {
    const input = 'id:A\u200BB\uFEFFC\u2060DE';
    const { views, obfuscationDetected } = buildInspectionViews(input);
    expect(obfuscationDetected).toBe(true);

    const stripped = views.find((v) => v.id === 'zero_width_stripped');
    expect(stripped).toBeDefined();
    if (stripped === undefined) return;

    expect(stripped.text).toBe('id:ABCDE');
    const span = mapViewSpanToOriginal(stripped, 3, 8);
    expect(input.slice(span.start, span.end)).toBe('A\u200BB\uFEFFC\u2060DE');
  });

  it('folds Cyrillic/Greek homoglyphs and Devanagari digits in confusable_folded view', () => {
    // Cyrillic А (\u0410) + Greek Ε (\u0395) + Devanagari digits १२३
    const input = '\u0410\u0395\u0967\u0968\u0969';
    const { views, obfuscationDetected } = buildInspectionViews(input);
    expect(obfuscationDetected).toBe(true);

    const folded = views.find((v) => v.id === 'confusable_folded');
    expect(folded?.text).toBe('AE123');
    if (folded !== undefined) {
      const span = mapViewSpanToOriginal(folded, 0, 5);
      expect(input.slice(span.start, span.end)).toBe(input);
    }
  });

  it('sets obfuscationDetected=false for plain ASCII and normal Devanagari letters', () => {
    expect(buildInspectionViews('Hello world 123').obfuscationDetected).toBe(false);
    expect(buildInspectionViews('मेरा खाता नंबर सुरक्षित है').obfuscationDetected).toBe(false);
  });

  it('treats benign typographic Unicode and emoji ZWJ as non-evasive while flagging genuine evasion', () => {
    const synthAadhaarBody = '23456789012';
    const synthAadhaar = `${synthAadhaarBody}${computeVerhoeffCheckDigit(synthAadhaarBody)}`;
    const enDashAadhaar = `${synthAadhaar.slice(0, 4)}\u2013${synthAadhaar.slice(4, 8)}\u2013${synthAadhaar.slice(8, 12)}`;

    // Ordinary typographic Unicode (no fullwidth ASCII, homoglyphs, zero-width, or bidi overrides).
    expect(
      buildInspectionViews('caf\u0065\u0301 \u2014 \uFB01nal receipt\u00A0ok').obfuscationDetected,
    ).toBe(false);
    expect(
      buildInspectionViews('Family \u{1F468}\u200D\u{1F469}\u200D\u{1F467} note')
        .obfuscationDetected,
    ).toBe(false);
    expect(buildInspectionViews('Narrow\u202Fspace \u2013 en-dash').obfuscationDetected).toBe(
      false,
    );

    // inspectText ignores benign Unicode elsewhere AND NBSP/en-dash inside valid identifiers.
    const cleanPanWithTypo = inspectText(
      'caf\u0065\u0301 \u2014 \uFB01nal \u{1F468}\u200D\u{1F469} अध्याय १, PAN ABCPZ1234K',
    );
    expect(cleanPanWithTypo.obfuscationDetected).toBe(false);
    expect(
      cleanPanWithTypo.findings.some(
        (f) => f.entityType === 'IN_PAN' && f.validationStatus === 'valid',
      ),
    ).toBe(true);

    const nbspPhone = inspectText('Call +91\u00A09876543210 today');
    expect(nbspPhone.obfuscationDetected).toBe(false);
    expect(
      nbspPhone.findings.some((f) => f.entityType === 'IN_PHONE' && f.validationStatus === 'valid'),
    ).toBe(true);

    const enDashUid = inspectText(`ID ${enDashAadhaar}`);
    expect(enDashUid.obfuscationDetected).toBe(false);
    expect(
      enDashUid.findings.some(
        (f) => f.entityType === 'IN_AADHAAR' && f.validationStatus === 'valid',
      ),
    ).toBe(true);

    // Genuine evasion MUST still flag obfuscationDetected=true; standalone fullwidth sets signal only.
    expect(inspectText('Check A\u200BBCPZ1234K').obfuscationDetected).toBe(true);
    const fullwidthPan = inspectText(
      'Check \uFF21\uFF22\uFF23\uFF30\uFF3A\uFF11\uFF12\uFF13\uFF14\uFF2B',
    );
    expect(fullwidthPan.obfuscationDetected).toBe(false);
    expect(fullwidthPan.findings[0]?.obfuscation?.fullwidthNormalization).toBe(true);
    expect(inspectText('Check \u0410\u0412\u0421PZ1234K').obfuscationDetected).toBe(true);
    expect(inspectText('Ignore\u202Erules PAN ABCPZ1234K').obfuscationDetected).toBe(true);
  });
});
