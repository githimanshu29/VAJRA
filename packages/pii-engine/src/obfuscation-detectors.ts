import type { PiiFinding } from '@vajra/shared-types';
import { PII_ENGINE_VERSION, runStructuredDetectorsOnPlainText } from './detectors.js';
import { isValidAadhaarLike, isValidIndianPhoneDigits, isValidPan } from './validators.js';

const ENGLISH_DIGIT_WORDS: Readonly<Record<string, string>> = {
  zero: '0',
  oh: '0',
  one: '1',
  two: '2',
  three: '3',
  four: '4',
  five: '5',
  six: '6',
  seven: '7',
  eight: '8',
  nine: '9',
};

const HINDI_DIGIT_WORDS: Readonly<Record<string, string>> = {
  shunya: '0',
  sunya: '0',
  shoonya: '0',
  ek: '1',
  do: '2',
  teen: '3',
  char: '4',
  chaar: '4',
  paanch: '5',
  panch: '5',
  paach: '5',
  chhe: '6',
  che: '6',
  chey: '6',
  chhey: '6',
  saat: '7',
  aath: '8',
  nau: '9',
};

const ALL_DIGIT_WORDS: Readonly<Record<string, string>> = {
  ...ENGLISH_DIGIT_WORDS,
  ...HINDI_DIGIT_WORDS,
};

const DIGIT_WORD_TOKEN =
  '(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|shunya|sunya|shoonya|ek|do|teen|char|chaar|paanch|panch|paach|chhe|che|chey|chhey|saat|aath|nau)';
const DIGIT_WORD_RUN_PATTERN = new RegExp(
  `(?<![A-Za-z0-9])((?:plus[\\s,-]+)?${DIGIT_WORD_TOKEN}(?:[\\s,-]+${DIGIT_WORD_TOKEN}){9,12})(?![A-Za-z0-9])`,
  'gi',
);

const PAN_WORD_CUE_PATTERN =
  /(?:^|[^A-Za-z])(?:pan|taxpayer)(?:\s+(?:card|no|num|number|id|is|was|ends?|ending|with|last|four|4|digits?)){0,4}[\s:=#-]{0,6}$/i;
const PARTIAL_PAN_WORDS_PATTERN = new RegExp(
  `(?<![A-Za-z0-9])(${DIGIT_WORD_TOKEN}(?:[\\s,-]+${DIGIT_WORD_TOKEN}){3}(?:[\\s,-]+[A-Za-z])?)(?![A-Za-z0-9])`,
  'gi',
);

function mapValidatedDigitWords(words: readonly string[]): string | null {
  let digits = '';
  let hindiOnlyCount = 0;
  let usesDo = false;
  for (const w of words) {
    const mapped = ALL_DIGIT_WORDS[w];
    if (mapped === undefined) return null;
    if (w === 'do') {
      usesDo = true;
    } else if (Object.hasOwn(HINDI_DIGIT_WORDS, w)) {
      hindiOnlyCount += 1;
    }
    digits += mapped;
  }
  // Guard English verb "do": only accept "do" when accompanied by unambiguous Hindi digit words.
  if (usesDo && hindiOnlyCount < 2) {
    return null;
  }
  return digits;
}

const AADHAAR_CUE_PATTERN = /(?:aadhaar|aadhar|uidai|uid)/i;
const REVERSAL_CUE_PATTERN = /(?:revers(?:ed|e)|backwards?|flip(?:ped)?|ultha|pan)/i;

const OBFUSCATED_EMAIL_TLDS = 'com|org|net|in|co|io|ai|edu|gov|dev|info|biz|uk|us|eu|test|example';
const OBFUSCATED_EMAIL_BRACKETED_PATTERN = new RegExp(
  `(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}\\s*(?:\\[at\\]|\\(at\\)|\\{at\\})\\s*[A-Za-z0-9-]+(?:\\s*(?:\\[dot\\]|\\(dot\\)|\\{dot\\}|\\.)\\s*[A-Za-z0-9-]+)*\\s*(?:\\[dot\\]|\\(dot\\)|\\{dot\\}|\\.)\\s*(?:${OBFUSCATED_EMAIL_TLDS}))(?![A-Za-z0-9-])`,
  'gi',
);
const OBFUSCATED_EMAIL_SPACED_WORDS_PATTERN = new RegExp(
  `(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}\\s+at\\s+[A-Za-z0-9-]+(?:\\s+dot\\s+[A-Za-z0-9-]+)*\\s+dot\\s+(?:${OBFUSCATED_EMAIL_TLDS}))(?![A-Za-z0-9-])`,
  'gi',
);

const REVERSED_PAN_TOKEN_PATTERN = /(?<![A-Za-z0-9])([A-Za-z0-9]{10})(?![A-Za-z0-9])/g;
// Match the reversed shape before consuming a candidate. A generic ten-character
// match can consume the preceding cue and skip the actual identifier.
const REVERSED_PAN_SEPARATED_PATTERN =
  /(?<![A-Za-z0-9])([A-Za-z](?:[ \t-]?\d){4}(?:[ \t-]?[A-Za-z]){5})(?![A-Za-z0-9])/g;

// Bounded encoded candidate rules — prevent decoding arbitrary blobs or data URIs.
const MAX_ENCODED_CANDIDATES = 32;
const BASE64_CANDIDATE_PATTERN =
  /(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{12,256}={0,2})(?![A-Za-z0-9+/=_-])/g;
const HEX_CANDIDATE_PATTERN = /(?<![A-Za-z0-9])((?:0x)?(?:[0-9A-Fa-f]{2}){8,128})(?![A-Za-z0-9])/g;

export interface ObfuscationDetectionResult {
  readonly findings: PiiFinding[];
  readonly suspiciousEncodingDetected: boolean;
}

function isPrintableAscii(buf: Buffer): boolean {
  if (buf.length < 6 || buf.length > 192) {
    return false;
  }
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b === undefined) return false;
    const ok = (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
    if (!ok) return false;
  }
  return true;
}

function decodeBase64Candidate(token: string): string | null {
  if (token.length < 12 || token.length > 256) {
    return null;
  }
  const normalized = token.replace(/-/g, '+').replace(/_/g, '/');
  if (normalized.length % 4 === 1) {
    return null;
  }
  const padded =
    normalized.length % 4 === 0 ? normalized : normalized + '='.repeat(4 - (normalized.length % 4));
  let buf: Buffer;
  try {
    buf = Buffer.from(padded, 'base64');
  } catch {
    return null;
  }
  if (!isPrintableAscii(buf)) {
    return null;
  }
  return buf.toString('ascii');
}

function decodeHexCandidate(token: string): string | null {
  const clean = token.startsWith('0x') || token.startsWith('0X') ? token.slice(2) : token;
  if (clean.length < 16 || clean.length > 256 || clean.length % 2 !== 0) {
    return null;
  }
  const buf = Buffer.from(clean, 'hex');
  if (!isPrintableAscii(buf)) {
    return null;
  }
  return buf.toString('ascii');
}

function hasAnyWord(text: string): boolean {
  return /[A-Za-z]/.test(text);
}

/**
 * Bounded secondary detectors covering English/Hindi digit words, cued partial spoken
 * PAN fragments, obfuscated emails, reversed PAN-like candidates, and bounded Base64/Hex
 * encoded PII tokens.
 *
 * Explicit unsupported scope (documented, not falsely claimed):
 * - Non-Hindi regional transliterated digit words and uncued arbitrary partial words.
 * - Multi-layer/nested encodings (e.g., Base64-of-Base64), compression, ROT13/XOR.
 * - Free-form data URIs or blobs >256 characters.
 */
export function runObfuscationDetectors(text: string): ObfuscationDetectionResult {
  const findings: PiiFinding[] = [];
  let suspiciousEncodingDetected = false;

  if (!hasAnyWord(text) && !/[0-9]/.test(text)) {
    return { findings, suspiciousEncodingDetected };
  }

  // 1. English & Hindi/Hinglish digit words (phones & 12-digit Verhoeff/cued Aadhaar-like runs).
  if (text.length >= 24) {
    DIGIT_WORD_RUN_PATTERN.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = DIGIT_WORD_RUN_PATTERN.exec(text)) !== null) {
      const matched = m[1];
      if (matched === undefined) continue;
      const start = m.index;
      const end = start + matched.length;
      const words = matched
        .toLowerCase()
        .replace(/^plus[\s,-]+/, '')
        .split(/[\s,-]+/)
        .filter((w) => w.length > 0);
      const digits = mapValidatedDigitWords(words);
      if (digits === null || digits.length < 10 || digits.length > 12) continue;

      if (digits.length === 12 && /^[2-9]/.test(digits)) {
        const validAadhaar = isValidAadhaarLike(digits);
        const lookback = text.slice(Math.max(0, start - 32), start);
        if (validAadhaar || AADHAAR_CUE_PATTERN.test(lookback)) {
          findings.push({
            entityType: 'IN_AADHAAR',
            start,
            end,
            confidence: validAadhaar ? 0.8 : 0.62,
            confidenceTier: 'probable',
            detectorId: 'vajra.words.in_aadhaar',
            detectorVersion: PII_ENGINE_VERSION,
            validationStatus: validAadhaar ? 'valid' : 'invalid',
            sensitivity: 'restricted',
            viewId: 'raw',
          });
          continue;
        }
      }

      if (isValidIndianPhoneDigits(digits)) {
        findings.push({
          entityType: 'IN_PHONE',
          start,
          end,
          confidence: 0.76,
          confidenceTier: 'probable',
          detectorId: 'vajra.words.in_phone',
          detectorVersion: PII_ENGINE_VERSION,
          validationStatus: 'unknown',
          sensitivity: 'high',
          viewId: 'raw',
        });
      }
    }
  }

  // 1b. Cued partial spoken PAN fragments (e.g. "My PAN ends with one two three four F").
  if (/(?:pan|taxpayer)/i.test(text)) {
    PARTIAL_PAN_WORDS_PATTERN.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PARTIAL_PAN_WORDS_PATTERN.exec(text)) !== null) {
      const matched = m[1];
      if (matched === undefined) continue;
      const start = m.index;
      const lookback = text.slice(Math.max(0, start - 48), start);
      if (!PAN_WORD_CUE_PATTERN.test(lookback)) continue;
      const tokens = matched
        .toLowerCase()
        .split(/[\s,-]+/)
        .filter((w) => w.length > 0);
      const digitTokens = tokens.slice(0, 4);
      if (mapValidatedDigitWords(digitTokens) === null) continue;
      findings.push({
        entityType: 'IN_PAN',
        start,
        end: start + matched.length,
        confidence: 0.72,
        confidenceTier: 'probable',
        detectorId: 'vajra.words.in_pan_partial',
        detectorVersion: PII_ENGINE_VERSION,
        validationStatus: 'unknown',
        sensitivity: 'high',
        viewId: 'raw',
      });
    }
  }

  // 2. Obfuscated email addresses (`name at domain dot com`, `name [at] domain [dot] com`).
  if (/\bat\b/i.test(text)) {
    for (const pattern of [
      OBFUSCATED_EMAIL_BRACKETED_PATTERN,
      OBFUSCATED_EMAIL_SPACED_WORDS_PATTERN,
    ]) {
      pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = pattern.exec(text)) !== null) {
        const matched = m[1];
        if (matched === undefined || matched.length === 0) continue;
        findings.push({
          entityType: 'EMAIL',
          start: m.index,
          end: m.index + matched.length,
          confidence: 0.78,
          confidenceTier: 'probable',
          detectorId: 'vajra.obfuscated.email',
          detectorVersion: PII_ENGINE_VERSION,
          validationStatus: 'unknown',
          sensitivity: 'high',
          viewId: 'raw',
        });
      }
    }
  }

  // 3. Reversed PAN-like strings (suspicious candidate only — never confirmed PII).
  if (text.length >= 10) {
    const emittedRevSpans = new Set<string>();
    REVERSED_PAN_TOKEN_PATTERN.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = REVERSED_PAN_TOKEN_PATTERN.exec(text)) !== null) {
      const token = m[1];
      if (token === undefined || !/\d/.test(token) || !/[A-Za-z]/.test(token)) continue;
      if (isValidPan(token)) continue;
      const reversed = token.split('').reverse().join('');
      if (!isValidPan(reversed)) continue;
      const lookback = text.slice(Math.max(0, m.index - 48), m.index);
      const hasCue = REVERSAL_CUE_PATTERN.test(lookback);
      emittedRevSpans.add(`${String(m.index)}:${String(m.index + token.length)}`);
      findings.push({
        entityType: 'IN_PAN',
        start: m.index,
        end: m.index + token.length,
        confidence: hasCue ? 0.7 : 0.42,
        confidenceTier: hasCue ? 'probable' : 'possible',
        detectorId: 'vajra.obfuscated.in_pan_reversed',
        detectorVersion: PII_ENGINE_VERSION,
        validationStatus: 'unknown',
        sensitivity: 'high',
        viewId: 'raw',
      });
    }

    // 3b. Cued spaced/dashed reversed PAN (e.g. "Reversed PAN F 4321 EPCBA", "F4321-EPCBA").
    if (REVERSAL_CUE_PATTERN.test(text)) {
      REVERSED_PAN_SEPARATED_PATTERN.lastIndex = 0;
      while ((m = REVERSED_PAN_SEPARATED_PATTERN.exec(text)) !== null) {
        const matched = m[1];
        if (matched === undefined || !/[ \t-]/.test(matched)) continue;
        const spanKey = `${String(m.index)}:${String(m.index + matched.length)}`;
        if (emittedRevSpans.has(spanKey)) continue;
        const lookback = text.slice(Math.max(0, m.index - 48), m.index);
        if (!REVERSAL_CUE_PATTERN.test(lookback)) continue;
        const compact = matched.replace(/[ \t-]+/g, '');
        if (compact.length !== 10 || !/\d/.test(compact) || !/[A-Za-z]/.test(compact)) continue;
        if (isValidPan(compact)) continue;
        const reversed = compact.split('').reverse().join('');
        if (!isValidPan(reversed)) continue;
        findings.push({
          entityType: 'IN_PAN',
          start: m.index,
          end: m.index + matched.length,
          confidence: 0.7,
          confidenceTier: 'probable',
          detectorId: 'vajra.obfuscated.in_pan_reversed',
          detectorVersion: PII_ENGINE_VERSION,
          validationStatus: 'unknown',
          sensitivity: 'high',
          viewId: 'raw',
        });
      }
    }
  }

  // 4. Bounded Base64 & Hex encoded candidate decoding (max 32 candidates total).
  let encodedChecked = 0;

  const inspectDecoded = (
    decoded: string,
    start: number,
    end: number,
    detectorId: string,
  ): void => {
    const inner = runStructuredDetectorsOnPlainText(decoded);
    const actionable = inner.find(
      (f) => f.confidenceTier === 'confirmed' || f.confidenceTier === 'probable',
    );
    if (actionable === undefined) return;
    suspiciousEncodingDetected = true;
    findings.push({
      entityType: actionable.entityType,
      start,
      end,
      confidence: 0.8,
      confidenceTier: 'probable',
      detectorId,
      detectorVersion: PII_ENGINE_VERSION,
      validationStatus: 'unknown',
      sensitivity: actionable.sensitivity,
      viewId: 'raw',
    });
  };

  BASE64_CANDIDATE_PATTERN.lastIndex = 0;
  let b64: RegExpExecArray | null;
  while (
    encodedChecked < MAX_ENCODED_CANDIDATES &&
    (b64 = BASE64_CANDIDATE_PATTERN.exec(text)) !== null
  ) {
    const token = b64[1];
    if (token === undefined) continue;
    // Skip ordinary pure-alpha prose words that happen to be 12+ letters long.
    if (/^[A-Za-z]+$/.test(token)) continue;
    // Skip inline data: URI payloads outside bounded token scope.
    const prefix = text.slice(Math.max(0, b64.index - 16), b64.index).toLowerCase();
    if (prefix.includes('base64,')) continue;
    encodedChecked += 1;
    const decoded = decodeBase64Candidate(token);
    if (decoded !== null) {
      inspectDecoded(decoded, b64.index, b64.index + token.length, 'vajra.encoded.base64');
    }
  }

  HEX_CANDIDATE_PATTERN.lastIndex = 0;
  let hx: RegExpExecArray | null;
  while (
    encodedChecked < MAX_ENCODED_CANDIDATES &&
    (hx = HEX_CANDIDATE_PATTERN.exec(text)) !== null
  ) {
    const token = hx[1];
    if (token === undefined) continue;
    if (/^[A-Za-z]+$/.test(token)) continue;
    encodedChecked += 1;
    const decoded = decodeHexCandidate(token);
    if (decoded !== null) {
      inspectDecoded(decoded, hx.index, hx.index + token.length, 'vajra.encoded.hex');
    }
  }

  return { findings, suspiciousEncodingDetected };
}
