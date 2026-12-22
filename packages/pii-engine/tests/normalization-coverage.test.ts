import { describe, expect, it } from 'vitest';
import {
  analyzeSpanObfuscation,
  buildCompactInspectionViews,
  buildInspectionViews,
  hasEvasionInSpan,
  hasSuspiciousZeroWidthOrBidi,
  mapViewSpanToOriginal,
} from '@vajra/pii-engine';

describe('PII normalization branch & boundary coverage', () => {
  it('classifies every individual ObfuscationSignals flag accurately', () => {
    // Zero-width only
    expect(analyzeSpanObfuscation('AB\u200BC', 0, 4)).toEqual({
      zeroWidthCharacter: true,
      bidiControl: false,
      mixedScript: false,
      mixedDigitScripts: false,
      homoglyphDetected: false,
      fullwidthNormalization: false,
    });
    // Bidi control only
    expect(analyzeSpanObfuscation('A\u202EB', 0, 3)).toEqual({
      zeroWidthCharacter: false,
      bidiControl: true,
      mixedScript: false,
      mixedDigitScripts: false,
      homoglyphDetected: false,
      fullwidthNormalization: false,
    });
    // Mixed Latin + Cyrillic homoglyph
    const cyr = analyzeSpanObfuscation('A\u04101', 0, 3);
    expect(cyr.mixedScript).toBe(true);
    expect(cyr.homoglyphDetected).toBe(true);
    // Mixed Latin + Greek homoglyph
    const grk = analyzeSpanObfuscation('B\u03922', 0, 3);
    expect(grk.mixedScript).toBe(true);
    expect(grk.homoglyphDetected).toBe(true);
    // Mixed ASCII + Devanagari digits
    const dig = analyzeSpanObfuscation('98\u0967\u0968', 0, 4);
    expect(dig.mixedDigitScripts).toBe(true);
    expect(dig.homoglyphDetected).toBe(false);
    // Fullwidth only is NOT suspicious evasion
    const fw = analyzeSpanObfuscation('\uFF21\uFF22', 0, 2);
    expect(fw.fullwidthNormalization).toBe(true);
    expect(hasEvasionInSpan('\uFF21\uFF22', 0, 2)).toBe(false);
    // Pure Devanagari digits are NOT evasive
    expect(hasEvasionInSpan('\u096F\u096E\u096D', 0, 3)).toBe(false);
    // Empty/benign ASCII
    expect(hasEvasionInSpan('ABC123', 0, 6)).toBe(false);
  });

  it('distinguishes benign Indic/emoji joiners from suspicious edge or ASCII joiners', () => {
    // Edge ZWJ/ZWNJ are suspicious.
    expect(hasSuspiciousZeroWidthOrBidi('\u200Dabc')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('abc\u200C')).toBe(true);
    // ZWNJ between ASCII letters is suspicious.
    expect(hasSuspiciousZeroWidthOrBidi('A\u200CB')).toBe(true);
    // ZWNJ between Devanagari letters is benign Indic typography.
    expect(hasSuspiciousZeroWidthOrBidi('\u0915\u200C\u0916')).toBe(false);
    // ZWJ between emoji surrogate pairs is benign.
    expect(hasSuspiciousZeroWidthOrBidi('\u{1F468}\u200D\u{1F4BB}')).toBe(false);
    // Non-emoji ZWJ between ASCII letters is suspicious.
    expect(hasSuspiciousZeroWidthOrBidi('a\u200Db')).toBe(true);
    // Asymmetric joiners (one Indic/emoji, one ASCII) must stay suspicious.
    expect(hasSuspiciousZeroWidthOrBidi('\u0915\u200Ca')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('a\u200C\u0915')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('\u{1F468}\u200Da')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('a\u200D\u{1F4BB}')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('x\u200D')).toBe(true);
    // BMP emoji joiner boundary (0x203C / double exclamation) + fullwidth boundaries (0xFF01 / 0xFF5E).
    expect(hasSuspiciousZeroWidthOrBidi('\u203C\u200D\u203C')).toBe(false);
    expect(analyzeSpanObfuscation('\uFF01\uFF5E', 0, 2).fullwidthNormalization).toBe(true);
    expect(analyzeSpanObfuscation('\uFF00\uFF5F', 0, 2).fullwidthNormalization).toBe(false);
    // Exact script/digit range boundary checks (A, Z, a, z, 0, 9, Devanagari ०/९, Cyrillic/Greek bounds).
    expect(analyzeSpanObfuscation('A\u0400Z\u04FF', 0, 4).mixedScript).toBe(true);
    expect(analyzeSpanObfuscation('a\u0370z\u03FF', 0, 4).mixedScript).toBe(true);
    expect(analyzeSpanObfuscation('0\u09669\u096F', 0, 4).mixedDigitScripts).toBe(true);
    // Bidi isolate / soft hyphen / BOM are suspicious.
    expect(hasSuspiciousZeroWidthOrBidi('x\u00ADy')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('x\u2066y')).toBe(true);
    expect(hasSuspiciousZeroWidthOrBidi('\uFEFFx')).toBe(true);
  });

  it('builds compact views minimally for ASCII, NFKC-only, ZW-only, and confusable inputs', () => {
    const ascii = buildCompactInspectionViews('plain ascii 1234');
    expect(ascii.views).toHaveLength(1);
    expect(ascii.views[0]?.identity).toBe(true);
    expect(ascii.obfuscationDetected).toBe(false);

    const nfkcOnly = buildCompactInspectionViews('\uFB01le e\u0301');
    expect(nfkcOnly.views.map((v) => v.id)).toEqual(['raw', 'nfkc']);
    expect(nfkcOnly.obfuscationDetected).toBe(false);

    const zwOnly = buildCompactInspectionViews('A\u200BB');
    expect(zwOnly.views.map((v) => v.id)).toEqual(['raw', 'zero_width_stripped']);
    expect(zwOnly.obfuscationDetected).toBe(true);

    const cfOnly = buildCompactInspectionViews('\u0410B');
    expect(cfOnly.views.map((v) => v.id)).toEqual(['raw', 'confusable_folded']);
    expect(cfOnly.obfuscationDetected).toBe(true);

    const leadingCombining = buildInspectionViews('\u0301e\u0301 😀 \u2014');
    const nfkc = leadingCombining.views.find((v) => v.id === 'nfkc');
    expect(nfkc?.text).toContain('é');
    expect(nfkc?.text.startsWith('\u0301')).toBe(true);
    expect(nfkc?.offsets[0]).toEqual({ start: 0, end: 1 });
    expect(leadingCombining.obfuscationDetected).toBe(false);

    // Surrogate-pair raw view offsets span 2 UTF-16 code units cleanly.
    const emojiRaw = buildInspectionViews('😀x').views[0];
    expect(emojiRaw?.id).toBe('raw');
    expect(emojiRaw?.offsets).toEqual([
      { start: 0, end: 2 },
      { start: 0, end: 2 },
      { start: 2, end: 3 },
    ]);

    // ASCII prefix immediately before combining cluster (ae\u0301 -> aé) preserves exact spans.
    const aeNfkc = buildInspectionViews('ae\u0301').views.find((v) => v.id === 'nfkc');
    expect(aeNfkc?.text).toBe('aé');
    expect(aeNfkc?.offsets).toEqual([
      { start: 0, end: 1 },
      { start: 1, end: 3 },
    ]);

    // NBSP (0x00A0) is already folded to space by NFKC, so no duplicate confusable_folded view is appended.
    const nbspOnly = buildCompactInspectionViews('a\u00A0b');
    expect(nbspOnly.views.map((v) => v.id)).toEqual(['raw', 'nfkc']);
    expect(nbspOnly.views[1]?.text).toBe('a b');
    expect(nbspOnly.obfuscationDetected).toBe(false);

    // Soft hyphen (0x00AD) produces zero_width_stripped view text with original offsets.
    const softHyphen = buildCompactInspectionViews('a\u00ADb');
    const zwView = softHyphen.views.find((v) => v.id === 'zero_width_stripped');
    expect(zwView?.text).toBe('ab');
    expect(zwView?.offsets).toEqual([
      { start: 0, end: 1 },
      { start: 2, end: 3 },
    ]);

    // Multiple kept ASCII chars before a homoglyph keep keepStart anchored at index 0.
    const multiKeep = buildCompactInspectionViews('ab\u0410c');
    const cfView = multiKeep.views.find((v) => v.id === 'confusable_folded');
    expect(cfView?.text).toBe('abAc');
    expect(cfView?.offsets).toEqual([
      { start: 0, end: 1 },
      { start: 1, end: 2 },
      { start: 2, end: 3 },
      { start: 3, end: 4 },
    ]);
  });

  it('throws RangeError on invalid mapViewSpanToOriginal bounds', () => {
    const view = buildCompactInspectionViews('hello').views[0];
    expect(view).toBeDefined();
    if (view === undefined) return;
    expect(mapViewSpanToOriginal(view, 1, 4)).toEqual({ start: 1, end: 4 });
    expect(() => {
      mapViewSpanToOriginal(view, -1, 2);
    }).toThrow(RangeError);
    expect(() => {
      mapViewSpanToOriginal(view, 3, 3);
    }).toThrow(RangeError);
    expect(() => {
      mapViewSpanToOriginal(view, 0, 99);
    }).toThrow(/out of bounds for length 5/);
    expect(() => {
      mapViewSpanToOriginal(view, 0.5, 2);
    }).toThrow(RangeError);
    expect(() => {
      mapViewSpanToOriginal({ id: 'nfkc', text: 'ab', offsets: [] }, 0, 2);
    }).toThrow(/Invalid view offset range \[0, 2\) for nfkc/);
  });
});
