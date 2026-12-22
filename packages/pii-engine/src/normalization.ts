import {
  hasSuspiciousObfuscation,
  type ObfuscationSignals,
  type PiiViewId,
} from '@vajra/shared-types';

export interface OriginalSpan {
  /** UTF-16 code-unit offset in the original string, inclusive. */
  readonly start: number;
  /** UTF-16 code-unit offset in the original string, exclusive. */
  readonly end: number;
}

export interface InspectionView {
  readonly id: PiiViewId;
  readonly text: string;
  /** Length === text.length (unless `identity === true`, where offsets are O(1) `{start,end}`). */
  readonly offsets: readonly OriginalSpan[];
  /** When true, view UTF-16 indices equal original UTF-16 indices 1:1 (zero allocation). */
  readonly identity?: boolean | undefined;
}

export interface InspectionViews {
  readonly originalLength: number;
  readonly views: readonly InspectionView[];
  readonly obfuscationDetected: boolean;
}

const COMBINING_MARK_PATTERN = /^\p{M}$/u;
const ZERO_WIDTH_CODE_POINTS = new Set<number>([
  0x00ad, // Soft hyphen
  0x034f, // Combining grapheme joiner
  0x061c, // Arabic letter mark
  0x180e, // Mongolian vowel separator
  0x200b, // Zero width space
  0x200c, // Zero width non-joiner
  0x200d, // Zero width joiner
  0x200e, // Left-to-right mark
  0x200f, // Right-to-left mark
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO
  0x2060, // Word joiner
  0x2061,
  0x2062,
  0x2063,
  0x2064,
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
  0x206a,
  0x206b,
  0x206c,
  0x206d,
  0x206e,
  0x206f,
  0xfeff, // Byte order mark / ZWNBSP
]);

const INDIC_DIGIT_BLOCKS = [
  { script: 'devanagari', zero: 0x0966 },
  { script: 'bengali', zero: 0x09e6 },
  { script: 'gurmukhi', zero: 0x0a66 },
  { script: 'gujarati', zero: 0x0ae6 },
  { script: 'oriya', zero: 0x0b66 },
  { script: 'tamil', zero: 0x0be6 },
  { script: 'telugu', zero: 0x0c66 },
  { script: 'kannada', zero: 0x0ce6 },
  { script: 'malayalam', zero: 0x0d66 },
] as const;

function buildIndicDigitMap(): Record<string, string> {
  const map: Record<string, string> = {};
  for (const block of INDIC_DIGIT_BLOCKS) {
    for (let d = 0; d <= 9; d += 1) {
      map[String.fromCodePoint(block.zero + d)] = String(d);
    }
  }
  return map;
}

const INDIC_DIGIT_MAP = buildIndicDigitMap();

function detectIndicDigitScript(cp: number): string | null {
  for (const block of INDIC_DIGIT_BLOCKS) {
    if (cp >= block.zero && cp <= block.zero + 9) {
      return block.script;
    }
  }
  return null;
}

/**
 * Bounded, documented confusable / digit-script folding table for inspection only.
 * Covers common Cyrillic/Greek Latin homoglyphs, major Indic decimal digits (0–9 across
 * Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada, Malayalam),
 * dash variants, and non-breaking/narrow whitespace characters.
 */
export const CONFUSABLE_MAP: Readonly<Record<string, string>> = {
  // Cyrillic uppercase lookalikes
  '\u0410': 'A',
  '\u0412': 'B',
  '\u0421': 'C',
  '\u0415': 'E',
  '\u041D': 'H',
  '\u0406': 'I',
  '\u041A': 'K',
  '\u041C': 'M',
  '\u041E': 'O',
  '\u0420': 'P',
  '\u0405': 'S',
  '\u0422': 'T',
  '\u0425': 'X',
  // Cyrillic lowercase lookalikes
  '\u0430': 'a',
  '\u0441': 'c',
  '\u0435': 'e',
  '\u0456': 'i',
  '\u043E': 'o',
  '\u0440': 'p',
  '\u0455': 's',
  '\u0445': 'x',
  '\u0443': 'y',
  // Greek uppercase lookalikes
  '\u0391': 'A',
  '\u0392': 'B',
  '\u0395': 'E',
  '\u0396': 'Z',
  '\u0397': 'H',
  '\u0399': 'I',
  '\u039A': 'K',
  '\u039C': 'M',
  '\u039D': 'N',
  '\u039F': 'O',
  '\u03A1': 'P',
  '\u03A4': 'T',
  '\u03A5': 'Y',
  '\u03A7': 'X',
  // Greek lowercase lookalikes
  '\u03BF': 'o',
  '\u03B1': 'a',
  '\u03B5': 'e',
  '\u03B9': 'i',
  // Major Indic decimal digits (Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada, Malayalam)
  ...INDIC_DIGIT_MAP,
  // Unicode hyphen/dash variants
  '\u2010': '-',
  '\u2011': '-',
  '\u2012': '-',
  '\u2013': '-',
  '\u2014': '-',
  '\u2015': '-',
  '\u2212': '-',
  // Non-breaking / narrow whitespace variants
  '\u00A0': ' ',
  '\u2007': ' ',
  '\u202F': ' ',
};

const BIDI_CONTROL_CODE_POINTS = new Set<number>([
  0x061c, // Arabic letter mark
  0x200e, // Left-to-right mark
  0x200f, // Right-to-left mark
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
]);

const BENIGN_TYPOGRAPHIC_KEYS = new Set<string>([
  '\u2010',
  '\u2011',
  '\u2012',
  '\u2013',
  '\u2014',
  '\u2015',
  '\u2212',
  '\u00A0',
  '\u2007',
  '\u202F',
  // Pure single-script Indic digits are legitimate script representations, NOT homoglyphs.
  ...Object.keys(INDIC_DIGIT_MAP),
]);

const EVASION_HOMOGLYPH_CODE_POINTS = new Set<number>(
  Object.keys(CONFUSABLE_MAP)
    .filter((key) => !BENIGN_TYPOGRAPHIC_KEYS.has(key))
    .map((key) => key.codePointAt(0))
    .filter((cp): cp is number => cp !== undefined),
);

const EMOJI_PATTERN = /\p{Extended_Pictographic}/u;

function isFullwidthAscii(codePoint: number): boolean {
  return codePoint >= 0xff01 && codePoint <= 0xff5e;
}

function isIndicCodePoint(cp: number): boolean {
  return cp >= 0x0900 && cp <= 0x0d7f;
}

function isEmojiCodePoint(cp: number): boolean {
  return cp >= 0x203c && EMOJI_PATTERN.test(String.fromCodePoint(cp));
}

function isBenignJoinerAt(text: string, index: number, cp: number): boolean {
  if (cp !== 0x200d && cp !== 0x200c) {
    return false;
  }
  const nextIndex = index + 1;
  if (index === 0 || nextIndex >= text.length) {
    return false;
  }
  const prevUnit = text.charCodeAt(index - 1);
  const prevCp =
    prevUnit >= 0xdc00 && prevUnit <= 0xdfff && index >= 2
      ? (text.codePointAt(index - 2) ?? prevUnit)
      : prevUnit;
  const nextCp = text.codePointAt(nextIndex);
  if (nextCp === undefined) {
    return false;
  }
  if (cp === 0x200d && isEmojiCodePoint(prevCp) && isEmojiCodePoint(nextCp)) {
    return true;
  }
  // Allow Indic ZWNJ/ZWJ between Indic script characters (outside ASCII identifiers).
  return isIndicCodePoint(prevCp) && isIndicCodePoint(nextCp);
}

/**
 * Returns true if `text` contains suspicious invisible/bidi-control characters
 * (excluding legitimate emoji ZWJ and Indic-script joiners).
 * Zero-allocation single-pass UTF-16 scan.
 */
export function hasSuspiciousZeroWidthOrBidi(text: string): boolean {
  for (let i = 0; i < text.length;) {
    const unit = text.charCodeAt(i);
    if (unit < 0x00ad) {
      i += 1;
      continue;
    }
    const cp = text.codePointAt(i) ?? unit;
    if (ZERO_WIDTH_CODE_POINTS.has(cp) && !isBenignJoinerAt(text, i, cp)) {
      return true;
    }
    i += cp > 0xffff ? 2 : 1;
  }
  return false;
}

/**
 * Classifies Unicode/script obfuscation evidence inside a single original span `[start, end)`.
 * Pure ASCII or pure Devanagari digits, ellipses, trademark symbols, ligatures, dashes,
 * and NBSP produce all-false signals. Fullwidth ASCII sets `fullwidthNormalization` only
 * (lower-severity informational signal, NOT automatic human approval).
 */
export function analyzeSpanObfuscation(
  text: string,
  start: number,
  end: number,
): ObfuscationSignals {
  const slice = text.slice(start, end);
  let zeroWidthCharacter = false;
  let bidiControl = false;
  let homoglyphDetected = false;
  let fullwidthNormalization = false;
  const letterScripts = new Set<string>();
  const digitScripts = new Set<string>();

  for (const ch of slice) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;

    if (BIDI_CONTROL_CODE_POINTS.has(cp)) {
      bidiControl = true;
      continue;
    }
    if (ZERO_WIDTH_CODE_POINTS.has(cp)) {
      zeroWidthCharacter = true;
      continue;
    }
    if (isFullwidthAscii(cp)) {
      fullwidthNormalization = true;
      continue;
    }
    if (EVASION_HOMOGLYPH_CODE_POINTS.has(cp)) {
      homoglyphDetected = true;
    }
    if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) {
      letterScripts.add('latin');
    } else if (cp >= 0x0400 && cp <= 0x04ff) {
      letterScripts.add('cyrillic');
    } else if (cp >= 0x0370 && cp <= 0x03ff) {
      letterScripts.add('greek');
    } else if (cp >= 0x30 && cp <= 0x39) {
      digitScripts.add('ascii');
    } else {
      const indicDigitScript = detectIndicDigitScript(cp);
      if (indicDigitScript !== null) {
        digitScripts.add(indicDigitScript);
      }
    }
  }

  return {
    zeroWidthCharacter,
    bidiControl,
    mixedScript: letterScripts.size > 1,
    mixedDigitScripts: digitScripts.size > 1,
    homoglyphDetected,
    fullwidthNormalization,
  };
}

/**
 * Returns true if the original matched span `[start, end)` contains any genuine
 * suspicious evasion signal (excludes benign scripts, typography, and standalone fullwidth).
 */
export function hasEvasionInSpan(text: string, start: number, end: number): boolean {
  return hasSuspiciousObfuscation(analyzeSpanObfuscation(text, start, end));
}

const CONFUSABLE_CODE_POINTS = new Set<number>(
  Object.keys(CONFUSABLE_MAP)
    .map((key) => key.codePointAt(0))
    .filter((cp): cp is number => cp !== undefined),
);

interface StringScanFlags {
  readonly hasPotentialNfkc: boolean;
  readonly hasZeroWidthOrBidi: boolean;
  readonly hasConfusable: boolean;
  readonly hasSuspiciousZeroWidth: boolean;
  readonly hasSuspiciousHomoglyph: boolean;
}

function scanStringFlags(text: string): StringScanFlags {
  let hasPotentialNfkc = false;
  let hasZeroWidthOrBidi = false;
  let hasConfusable = false;
  let hasSuspiciousZeroWidth = false;
  let hasSuspiciousHomoglyph = false;

  for (let i = 0; i < text.length;) {
    const unit = text.charCodeAt(i);
    if (unit < 0x80) {
      i += 1;
      continue;
    }
    const cp = text.codePointAt(i) ?? unit;
    if (cp >= 0x00a0) {
      hasPotentialNfkc = true;
    }
    if (ZERO_WIDTH_CODE_POINTS.has(cp)) {
      hasZeroWidthOrBidi = true;
      if (!hasSuspiciousZeroWidth && !isBenignJoinerAt(text, i, cp)) {
        hasSuspiciousZeroWidth = true;
      }
    }
    if (CONFUSABLE_CODE_POINTS.has(cp)) {
      hasConfusable = true;
      if (EVASION_HOMOGLYPH_CODE_POINTS.has(cp)) {
        hasSuspiciousHomoglyph = true;
      }
    }
    i += cp > 0xffff ? 2 : 1;
  }

  return {
    hasPotentialNfkc,
    hasZeroWidthOrBidi,
    hasConfusable,
    hasSuspiciousZeroWidth,
    hasSuspiciousHomoglyph,
  };
}

function hasAnySuspiciousHomoglyph(text: string): boolean {
  for (let i = 0; i < text.length;) {
    const unit = text.charCodeAt(i);
    if (unit < 0x80) {
      i += 1;
      continue;
    }
    const cp = text.codePointAt(i) ?? unit;
    if (EVASION_HOMOGLYPH_CODE_POINTS.has(cp)) {
      return true;
    }
    i += cp > 0xffff ? 2 : 1;
  }
  return false;
}

function appendMapped(
  outChars: string[],
  outOffsets: OriginalSpan[],
  value: string,
  span: OriginalSpan,
): void {
  if (value.length === 0) {
    return;
  }
  outChars.push(value);
  for (let i = 0; i < value.length; i += 1) {
    outOffsets.push(span);
  }
}

function buildIdentityRawView(original: string): InspectionView {
  return { id: 'raw', text: original, offsets: [], identity: true };
}

function buildRawView(original: string): InspectionView {
  const outOffsets = new Array<OriginalSpan>(original.length);
  for (let i = 0; i < original.length;) {
    const cp = original.codePointAt(i);
    const width = cp !== undefined && cp > 0xffff ? 2 : 1;
    const span: OriginalSpan = { start: i, end: i + width };
    outOffsets[i] = span;
    if (width === 2) {
      outOffsets[i + 1] = span;
    }
    i += width;
  }

  return { id: 'raw', text: original, offsets: outOffsets };
}

/**
 * Groups each base code point with its immediately following combining marks so
 * NFKC can canonically compose sequences like `e\u0301` -> `é` while preserving
 * exact UTF-16 spans into the original string. Fast-paths pure ASCII code units
 * without invoking `.normalize('NFKC')` or Unicode property regexes.
 */
function buildNfkcView(original: string): InspectionView {
  const outChars: string[] = [];
  const outOffsets: OriginalSpan[] = [];
  let asciiStart = -1;
  let cluster = '';
  let clusterStart = 0;

  const flushAscii = (end: number): void => {
    if (asciiStart >= 0) {
      outChars.push(original.slice(asciiStart, end));
      for (let j = asciiStart; j < end; j += 1) {
        outOffsets.push({ start: j, end: j + 1 });
      }
      asciiStart = -1;
    }
  };

  const flushCluster = (clusterEnd: number): void => {
    if (cluster.length === 0) {
      return;
    }
    const normalized =
      cluster.length === 1 && cluster.charCodeAt(0) < 0x00a0 ? cluster : cluster.normalize('NFKC');
    appendMapped(outChars, outOffsets, normalized, { start: clusterStart, end: clusterEnd });
    cluster = '';
  };

  for (let i = 0; i < original.length;) {
    const unit = original.charCodeAt(i);
    const cp = unit >= 0xd800 && unit <= 0xdbff ? (original.codePointAt(i) ?? unit) : unit;
    const width = cp > 0xffff ? 2 : 1;
    const nextCursor = i + width;

    if (width === 1 && unit < 0x80) {
      if (cluster.length > 0) {
        // ASCII cannot be a combining mark; flush the previous cluster first.
        flushCluster(i);
      }
      if (asciiStart < 0) {
        asciiStart = i;
      }
      i = nextCursor;
      continue;
    }

    const ch = original.slice(i, nextCursor);
    if (cp >= 0x0300 && COMBINING_MARK_PATTERN.test(ch)) {
      if (cluster.length > 0) {
        cluster += ch;
      } else if (asciiStart >= 0 && i > asciiStart) {
        // Pull the immediately preceding ASCII base char into this cluster so e\u0301 -> é.
        const baseStart = i - 1;
        flushAscii(baseStart);
        cluster = original.slice(baseStart, nextCursor);
        clusterStart = baseStart;
      } else {
        cluster = ch;
        clusterStart = i;
      }
    } else {
      flushAscii(i);
      flushCluster(i);
      cluster = ch;
      clusterStart = i;
    }
    i = nextCursor;
  }
  flushAscii(original.length);
  flushCluster(original.length);

  return { id: 'nfkc', text: outChars.join(''), offsets: outOffsets };
}

function mergeOriginalSpan(view: InspectionView, start: number, end: number): OriginalSpan {
  if (view.identity === true) {
    return { start, end };
  }
  const first = view.offsets[start];
  const last = view.offsets[end - 1];
  if (first === undefined || last === undefined) {
    throw new Error(`Invalid view offset range [${String(start)}, ${String(end)}) for ${view.id}`);
  }
  return { start: first.start, end: last.end };
}

function buildZeroWidthStrippedView(source: InspectionView): InspectionView {
  const outChars: string[] = [];
  const outOffsets: OriginalSpan[] = [];
  const text = source.text;
  let keepStart = -1;

  const flushKeep = (end: number): void => {
    if (keepStart >= 0) {
      outChars.push(text.slice(keepStart, end));
      for (let j = keepStart; j < end; j += 1) {
        outOffsets.push(mergeOriginalSpan(source, j, j + 1));
      }
      keepStart = -1;
    }
  };

  for (let i = 0; i < text.length;) {
    const unit = text.charCodeAt(i);
    const cp = unit >= 0xd800 && unit <= 0xdbff ? (text.codePointAt(i) ?? unit) : unit;
    const width = cp > 0xffff ? 2 : 1;
    if (unit >= 0x00ad && ZERO_WIDTH_CODE_POINTS.has(cp)) {
      flushKeep(i);
    } else if (keepStart < 0) {
      keepStart = i;
    }
    i += width;
  }
  flushKeep(text.length);

  return { id: 'zero_width_stripped', text: outChars.join(''), offsets: outOffsets };
}

function buildConfusableFoldedView(source: InspectionView): InspectionView {
  const outChars: string[] = [];
  const outOffsets: OriginalSpan[] = [];
  const text = source.text;
  let keepStart = -1;

  const flushKeep = (end: number): void => {
    if (keepStart >= 0) {
      outChars.push(text.slice(keepStart, end));
      for (let j = keepStart; j < end; j += 1) {
        outOffsets.push(mergeOriginalSpan(source, j, j + 1));
      }
      keepStart = -1;
    }
  };

  for (let i = 0; i < text.length;) {
    const unit = text.charCodeAt(i);
    const cp = unit >= 0xd800 && unit <= 0xdbff ? (text.codePointAt(i) ?? unit) : unit;
    const width = cp > 0xffff ? 2 : 1;
    const ch = unit >= 0x80 ? text.slice(i, i + width) : undefined;
    const mapped = ch !== undefined ? CONFUSABLE_MAP[ch] : undefined;
    if (mapped !== undefined) {
      flushKeep(i);
      appendMapped(outChars, outOffsets, mapped, mergeOriginalSpan(source, i, i + width));
    } else if (keepStart < 0) {
      keepStart = i;
    }
    i += width;
  }
  flushKeep(text.length);

  return { id: 'confusable_folded', text: outChars.join(''), offsets: outOffsets };
}

/**
 * Builds only the distinct non-identity inspection views required for `original`.
 * Pure ASCII inputs allocate zero `OriginalSpan` objects and scan exactly one view.
 * Produces identical resolved findings and UTF-16 spans to `buildInspectionViews`.
 */
export function buildCompactInspectionViews(original: string): InspectionViews {
  const flags = scanStringFlags(original);
  const raw = buildIdentityRawView(original);
  const views: InspectionView[] = [raw];

  let prev: InspectionView = raw;
  if (flags.hasPotentialNfkc) {
    const nfkc = buildNfkcView(original);
    if (nfkc.text !== prev.text) {
      views.push(nfkc);
    }
    prev = nfkc;
  }
  if (flags.hasZeroWidthOrBidi) {
    const zw = buildZeroWidthStrippedView(prev);
    if (zw.text !== prev.text) {
      views.push(zw);
    }
    prev = zw;
  }
  if (flags.hasConfusable) {
    const cf = buildConfusableFoldedView(prev);
    if (cf.text !== prev.text) {
      views.push(cf);
    }
  }

  return {
    originalLength: original.length,
    views,
    obfuscationDetected: flags.hasSuspiciousZeroWidth || flags.hasSuspiciousHomoglyph,
  };
}

export function buildInspectionViews(original: string): InspectionViews {
  const raw = buildRawView(original);
  const nfkc = buildNfkcView(original);
  const zeroWidthStripped = buildZeroWidthStrippedView(nfkc);
  const confusableFolded = buildConfusableFoldedView(zeroWidthStripped);

  const obfuscationDetected =
    hasSuspiciousZeroWidthOrBidi(original) || hasAnySuspiciousHomoglyph(original);

  return {
    originalLength: original.length,
    views: [raw, nfkc, zeroWidthStripped, confusableFolded],
    obfuscationDetected,
  };
}

/**
 * Maps a match span [viewStart, viewEnd) in an inspection view back to exact
 * UTF-16 code-unit bounds [start, end) in the original unmodified string.
 */
export function mapViewSpanToOriginal(
  view: InspectionView,
  viewStart: number,
  viewEnd: number,
): OriginalSpan {
  if (
    !Number.isInteger(viewStart) ||
    !Number.isInteger(viewEnd) ||
    viewStart < 0 ||
    viewEnd <= viewStart ||
    viewEnd > view.text.length
  ) {
    throw new RangeError(
      `View span [${String(viewStart)}, ${String(viewEnd)}) out of bounds for length ${String(view.text.length)}`,
    );
  }
  return mergeOriginalSpan(view, viewStart, viewEnd);
}
