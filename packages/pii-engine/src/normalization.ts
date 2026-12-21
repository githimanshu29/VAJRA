import type { PiiViewId } from '@vajra/shared-types';

export interface OriginalSpan {
  /** UTF-16 code-unit offset in the original string, inclusive. */
  readonly start: number;
  /** UTF-16 code-unit offset in the original string, exclusive. */
  readonly end: number;
}

export interface InspectionView {
  readonly id: PiiViewId;
  readonly text: string;
  /** Length === text.length; offsets[i] maps view UTF-16 code unit i back to original text. */
  readonly offsets: readonly OriginalSpan[];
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

function isZeroWidthChar(ch: string): boolean {
  const codePoint = ch.codePointAt(0);
  return codePoint !== undefined && ZERO_WIDTH_CODE_POINTS.has(codePoint);
}

/**
 * Bounded, documented confusable / digit-script folding table for inspection only.
 * Covers common Cyrillic/Greek Latin homoglyphs, Devanagari digits (Hinglish context),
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
  // Devanagari digits (०–९)
  '\u0966': '0',
  '\u0967': '1',
  '\u0968': '2',
  '\u0969': '3',
  '\u096A': '4',
  '\u096B': '5',
  '\u096C': '6',
  '\u096D': '7',
  '\u096E': '8',
  '\u096F': '9',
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
]);

const EVASION_CONFUSABLE_CODE_POINTS = new Set<number>(
  Object.keys(CONFUSABLE_MAP)
    .filter((key) => !BENIGN_TYPOGRAPHIC_KEYS.has(key))
    .map((key) => key.codePointAt(0))
    .filter((cp): cp is number => cp !== undefined),
);

const EMOJI_PATTERN = /\p{Extended_Pictographic}/u;

function isFullwidthAscii(codePoint: number): boolean {
  return codePoint >= 0xff01 && codePoint <= 0xff5e;
}

function isIndicScriptChar(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const cp = ch.codePointAt(0);
  return cp !== undefined && cp >= 0x0900 && cp <= 0x0d7f;
}

function isBenignJoiner(chars: readonly string[], index: number): boolean {
  const ch = chars[index];
  if (ch !== '\u200D' && ch !== '\u200C') {
    return false;
  }
  const prev = chars[index - 1];
  const next = chars[index + 1];
  if (ch === '\u200D' && prev !== undefined && next !== undefined) {
    if (EMOJI_PATTERN.test(prev) && EMOJI_PATTERN.test(next)) {
      return true;
    }
  }
  // Allow Indic ZWNJ/ZWJ between Indic script characters (outside ASCII identifiers).
  return isIndicScriptChar(prev) && isIndicScriptChar(next);
}

/**
 * Returns true if `text` contains suspicious invisible/bidi-control characters
 * (excluding legitimate emoji ZWJ and Indic-script joiners).
 */
export function hasSuspiciousZeroWidthOrBidi(text: string): boolean {
  const chars = Array.from(text);
  for (let i = 0; i < chars.length; i += 1) {
    const ch = chars[i];
    const cp = ch?.codePointAt(0);
    if (cp !== undefined && ZERO_WIDTH_CODE_POINTS.has(cp) && !isBenignJoiner(chars, i)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true if the original matched span `[start, end)` contains any genuine
 * evasion code point (zero-width/bidi controls, fullwidth ASCII, Cyrillic/Greek
 * homoglyphs, or Devanagari digits). Benign ligatures, composed accents, dashes,
 * and NBSP/narrow spaces do NOT trigger evasion.
 */
export function hasEvasionInSpan(text: string, start: number, end: number): boolean {
  for (const ch of text.slice(start, end)) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (
      ZERO_WIDTH_CODE_POINTS.has(cp) ||
      isFullwidthAscii(cp) ||
      EVASION_CONFUSABLE_CODE_POINTS.has(cp)
    ) {
      return true;
    }
  }
  return false;
}

function hasAnyEvasionCodePoint(text: string): boolean {
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (isFullwidthAscii(cp) || EVASION_CONFUSABLE_CODE_POINTS.has(cp)) {
      return true;
    }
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

function buildRawView(original: string): InspectionView {
  const outChars: string[] = [];
  const outOffsets: OriginalSpan[] = [];
  let cursor = 0;

  for (const ch of original) {
    const end = cursor + ch.length;
    appendMapped(outChars, outOffsets, ch, { start: cursor, end });
    cursor = end;
  }

  return { id: 'raw', text: outChars.join(''), offsets: outOffsets };
}

/**
 * Groups each base code point with its immediately following combining marks so
 * NFKC can canonically compose sequences like `e\u0301` -> `é` while preserving
 * exact UTF-16 spans into the original string.
 */
function buildNfkcView(original: string): InspectionView {
  const outChars: string[] = [];
  const outOffsets: OriginalSpan[] = [];
  let cursor = 0;
  let cluster = '';
  let clusterStart = 0;

  const flushCluster = (clusterEnd: number): void => {
    if (cluster.length === 0) {
      return;
    }
    const normalized = cluster.normalize('NFKC');
    appendMapped(outChars, outOffsets, normalized, { start: clusterStart, end: clusterEnd });
    cluster = '';
  };

  for (const ch of original) {
    const nextCursor = cursor + ch.length;
    if (cluster.length > 0 && COMBINING_MARK_PATTERN.test(ch)) {
      cluster += ch;
    } else {
      flushCluster(cursor);
      cluster = ch;
      clusterStart = cursor;
    }
    cursor = nextCursor;
  }
  flushCluster(cursor);

  return { id: 'nfkc', text: outChars.join(''), offsets: outOffsets };
}

function mergeOriginalSpan(view: InspectionView, start: number, end: number): OriginalSpan {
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
  let cursor = 0;

  for (const ch of source.text) {
    const end = cursor + ch.length;
    if (!isZeroWidthChar(ch)) {
      appendMapped(outChars, outOffsets, ch, mergeOriginalSpan(source, cursor, end));
    }
    cursor = end;
  }

  return { id: 'zero_width_stripped', text: outChars.join(''), offsets: outOffsets };
}

function buildConfusableFoldedView(source: InspectionView): InspectionView {
  const outChars: string[] = [];
  const outOffsets: OriginalSpan[] = [];
  let cursor = 0;

  for (const ch of source.text) {
    const end = cursor + ch.length;
    const mapped = CONFUSABLE_MAP[ch] ?? ch;
    appendMapped(outChars, outOffsets, mapped, mergeOriginalSpan(source, cursor, end));
    cursor = end;
  }

  return { id: 'confusable_folded', text: outChars.join(''), offsets: outOffsets };
}

export function buildInspectionViews(original: string): InspectionViews {
  const raw = buildRawView(original);
  const nfkc = buildNfkcView(original);
  const zeroWidthStripped = buildZeroWidthStrippedView(nfkc);
  const confusableFolded = buildConfusableFoldedView(zeroWidthStripped);

  const obfuscationDetected =
    hasSuspiciousZeroWidthOrBidi(original) || hasAnyEvasionCodePoint(original);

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
