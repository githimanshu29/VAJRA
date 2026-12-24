import type {
  PiiConfidenceTier,
  PiiEntityType,
  PiiFinding,
  PiiSensitivity,
  PiiValidationStatus,
  PiiViewId,
} from '@vajra/shared-types';
import { mapViewSpanToOriginal, type InspectionView } from './normalization.js';
import {
  isValidAadhaarLike,
  isValidGstin,
  isValidIfsc,
  isValidIndianPhoneDigits,
  isValidPan,
} from './validators.js';

export const PII_ENGINE_VERSION = '0.7.0';

const UUID_PREFIX_BEFORE_NODE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-$/i;

function isInsideUuidTrailingNode(text: string, viewStart: number): boolean {
  if (viewStart < 24) return false;
  return UUID_PREFIX_BEFORE_NODE.test(text.slice(viewStart - 24, viewStart));
}

function stripAllowedSeparators(value: string): string {
  return value.replace(/[ \t\u00A0-]+/g, '');
}

function hasAllowedSeparators(value: string): boolean {
  return /[ \t\u00A0-]/.test(value);
}

const CONTEXT_LOOKBACK_CHARS = 32;

const CONTEXT_CUE_PATTERNS: Readonly<Partial<Record<PiiEntityType, RegExp>>> = {
  IN_AADHAAR:
    /(?:^|[^A-Za-z])(?:aadhaar|aadhar|uidai|uid)(?:\s+(?:no|num|number|id|card|is|was|ref|draft|copy)){0,2}[\s:=#-]{0,6}$/i,
  IN_PAN:
    /(?:^|[^A-Za-z])(?:pan|taxpayer)(?:\s+(?:no|num|number|id|card|is|was|ref|draft|code)){0,2}[\s:=#-]{0,6}$/i,
  IN_GSTIN:
    /(?:^|[^A-Za-z])(?:gstin|gst)(?:\s+(?:no|num|number|id|is|was|ref|draft|code)){0,2}[\s:=#-]{0,6}$/i,
  IN_IFSC: /(?:^|[^A-Za-z])ifsc(?:\s+(?:no|num|number|code|is|was)){0,2}[\s:=#-]{0,6}$/i,
  IN_PHONE:
    /(?:^|[^A-Za-z])(?:phone|mobile|mob|tel|whatsapp|call)(?:\s+(?:no|num|number|is|was|at)){0,2}[\s:=#-]{0,6}$/i,
};

function hasContextCueBefore(
  viewText: string,
  viewStart: number,
  entityType: PiiEntityType,
): boolean {
  const pattern = CONTEXT_CUE_PATTERNS[entityType];
  if (pattern === undefined) return false;
  const window = viewText.slice(Math.max(0, viewStart - CONTEXT_LOOKBACK_CHARS), viewStart);
  return pattern.test(window);
}

const UPI_PSP_HANDLES = [
  'upi',
  'ybl',
  'okaxis',
  'okhdfcbank',
  'okicici',
  'oksbi',
  'paytm',
  'ibl',
  'axl',
  'apl',
  'fbl',
  'pingpay',
  'postbank',
  'kotak',
  'icici',
  'hdfcbank',
  'sbi',
  'axisbank',
  'freecharge',
  'airtel',
  'jio',
  'indus',
  'unionbank',
  'barodampay',
  'federal',
  'rbl',
  'hsbc',
  'citi',
].join('|');

interface DetectorSpec {
  readonly detectorId: string;
  readonly entityType: PiiEntityType;
  readonly sensitivity: PiiSensitivity;
  readonly pattern: RegExp;
  readonly requires: 'digit' | 'at';
  readonly captureGroup: number;
  readonly evaluate: (
    matched: string,
    hasContextCue: boolean,
  ) => {
    readonly validationStatus: PiiValidationStatus;
    readonly confidenceTier: PiiConfidenceTier;
    readonly baseConfidence: number;
  };
}

const VIEW_CONFIDENCE_PENALTY: Readonly<Record<PiiViewId, number>> = {
  raw: 0,
  nfkc: 0,
  zero_width_stripped: 0.05,
  confusable_folded: 0.08,
};

function clampConfidence(value: number): number {
  return Math.max(0.1, Math.min(1, Math.round(value * 100) / 100));
}

const STRUCTURED_DETECTORS: readonly DetectorSpec[] = [
  {
    detectorId: 'vajra.regex.in_gstin',
    entityType: 'IN_GSTIN',
    sensitivity: 'high',
    pattern:
      /(?<![A-Za-z0-9])(\d{2}[ \t-]{0,2}[A-Za-z]{5}[ \t-]{0,2}\d{4}[ \t-]{0,2}[A-Za-z][ \t-]{0,2}[1-9A-Za-z][ \t-]{0,2}Z[ \t-]{0,2}[0-9A-Za-z])(?![A-Za-z0-9])/gi,
    requires: 'digit',
    captureGroup: 1,
    evaluate: (matched, hasCue) => {
      const compact = stripAllowedSeparators(matched);
      const separated = hasAllowedSeparators(matched);
      return isValidGstin(compact)
        ? {
            validationStatus: 'valid',
            confidenceTier: 'confirmed',
            baseConfidence: separated ? 0.88 : 0.96,
          }
        : hasCue
          ? { validationStatus: 'invalid', confidenceTier: 'probable', baseConfidence: 0.65 }
          : { validationStatus: 'invalid', confidenceTier: 'possible', baseConfidence: 0.35 };
    },
  },
  {
    detectorId: 'vajra.regex.in_pan',
    entityType: 'IN_PAN',
    sensitivity: 'high',
    // Flat linear pattern supporting contiguous, segment-spaced, arbitrary grouped, or dashed PAN
    // (no nested quantifiers). Trailing (?!-[A-Za-z]) prevents prose like "alpha 2026 x-ray" matching.
    pattern:
      /(?<![A-Za-z0-9])([A-Za-z](?:[ \t-]?[A-Za-z]){4}[ \t-]{0,2}\d(?:[ \t-]?\d){3}[ \t-]{0,2}[A-Za-z])(?![A-Za-z0-9])(?!-[A-Za-z])/gi,
    requires: 'digit',
    captureGroup: 1,
    evaluate: (matched, hasCue) => {
      const compact = stripAllowedSeparators(matched);
      const separated = hasAllowedSeparators(matched);
      return isValidPan(compact)
        ? {
            validationStatus: 'valid',
            confidenceTier: 'confirmed',
            baseConfidence: separated ? 0.88 : 0.95,
          }
        : hasCue
          ? { validationStatus: 'invalid', confidenceTier: 'probable', baseConfidence: 0.65 }
          : { validationStatus: 'invalid', confidenceTier: 'possible', baseConfidence: 0.4 };
    },
  },
  {
    detectorId: 'vajra.regex.in_aadhaar',
    entityType: 'IN_AADHAAR',
    sensitivity: 'restricted',
    // Supports contiguous 12-digit, 4-4-4, 4-8, and 8-4 groupings (excl. RFC-4122 UUID trailing nodes).
    pattern: /(?<!\d)([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})(?!\d)/g,
    requires: 'digit',
    captureGroup: 1,
    evaluate: (matched, hasCue) =>
      isValidAadhaarLike(matched)
        ? { validationStatus: 'valid', confidenceTier: 'confirmed', baseConfidence: 0.96 }
        : hasCue
          ? { validationStatus: 'invalid', confidenceTier: 'probable', baseConfidence: 0.65 }
          : { validationStatus: 'invalid', confidenceTier: 'possible', baseConfidence: 0.35 },
  },
  {
    detectorId: 'vajra.regex.in_ifsc',
    entityType: 'IN_IFSC',
    sensitivity: 'high',
    pattern: /(?<![A-Za-z0-9])([A-Za-z]{4}[ \t-]{0,2}0[ \t-]{0,2}[A-Za-z0-9]{6})(?![A-Za-z0-9])/gi,
    requires: 'digit',
    captureGroup: 1,
    evaluate: (matched, hasCue) => {
      const compact = stripAllowedSeparators(matched);
      const separated = hasAllowedSeparators(matched);
      return isValidIfsc(compact)
        ? {
            validationStatus: 'valid',
            confidenceTier: 'confirmed',
            baseConfidence: separated ? 0.85 : 0.9,
          }
        : hasCue
          ? { validationStatus: 'invalid', confidenceTier: 'probable', baseConfidence: 0.6 }
          : { validationStatus: 'invalid', confidenceTier: 'possible', baseConfidence: 0.3 };
    },
  },
  {
    detectorId: 'vajra.regex.in_bank_account',
    entityType: 'IN_BANK_ACCOUNT',
    sensitivity: 'restricted',
    // Require nearby banking cue word (incl. Hinglish "khata") to curb order-ID false positives.
    pattern:
      /(?<![A-Za-z])(?:account|acct|a\/c|acc(?:\s*no)?|bank\s*(?:account|acc|a\/c|no)|khata)(?:\s*(?:number|no|num|#))?(?:\s+(?:is|was))?[\s:=#(>-]{0,8}(\d{9,18})(?!\d)/gi,
    requires: 'digit',
    captureGroup: 1,
    evaluate: () => ({
      validationStatus: 'unknown',
      confidenceTier: 'probable',
      baseConfidence: 0.78,
    }),
  },
  {
    detectorId: 'vajra.regex.email',
    entityType: 'EMAIL',
    sensitivity: 'high',
    pattern:
      /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?![A-Za-z0-9-])/g,
    requires: 'at',
    captureGroup: 1,
    evaluate: () => ({
      validationStatus: 'valid',
      confidenceTier: 'confirmed',
      baseConfidence: 0.95,
    }),
  },
  {
    detectorId: 'vajra.regex.in_upi',
    entityType: 'IN_UPI',
    sensitivity: 'high',
    pattern: new RegExp(
      `(?<![A-Za-z0-9._-])([A-Za-z0-9._-]{2,64}@(?:${UPI_PSP_HANDLES}))(?![A-Za-z0-9-])(?!\\.[A-Za-z0-9])`,
      'gi',
    ),
    requires: 'at',
    captureGroup: 1,
    evaluate: () => ({
      validationStatus: 'valid',
      confidenceTier: 'confirmed',
      baseConfidence: 0.88,
    }),
  },
  {
    detectorId: 'vajra.regex.in_phone',
    entityType: 'IN_PHONE',
    sensitivity: 'high',
    // Supports +91 / (+91) / 91 / (91) / 0 prefixes and arbitrary space/hyphen/dot groupings
    // (incl. 2-3-3-2, 3-2-3-2, 2-2-2-2-2, +91.98765.43210) in linear time.
    // Strict digit/dot lookarounds prevent matching versions, IPv4s, or longer numeric strings.
    pattern:
      /(?<![A-Za-z0-9.])((?:(?:\(\+91\)|\(91\)|\+?91)[\s.-]?|0)?[6-9](?:[ \t.-]?\d){9})(?![A-Za-z0-9]|\.\d)/g,
    requires: 'digit',
    captureGroup: 1,
    evaluate: (matched, hasCue) =>
      isValidIndianPhoneDigits(matched)
        ? { validationStatus: 'valid', confidenceTier: 'confirmed', baseConfidence: 0.86 }
        : hasCue
          ? { validationStatus: 'invalid', confidenceTier: 'probable', baseConfidence: 0.6 }
          : { validationStatus: 'invalid', confidenceTier: 'possible', baseConfidence: 0.3 },
  },
];

function findCaptureStart(match: RegExpExecArray, captureValue: string): number {
  const full = match[0];
  const relativeIndex = full.lastIndexOf(captureValue);
  return relativeIndex >= 0 ? match.index + relativeIndex : match.index;
}

function hasAsciiDigit(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      return true;
    }
  }
  return false;
}

/**
 * Runs all deterministic structured PII detectors against a single inspection view
 * and maps every match back to original UTF-16 offsets without storing raw values.
 * Uses precompiled regexes and O(N) character guards (`@` / ASCII digit) to eliminate
 * redundant compilation and unnecessary full-text passes.
 */
export function runDetectorsOnView(view: InspectionView): PiiFinding[] {
  const text = view.text;
  const hasDigit = hasAsciiDigit(text);
  const hasAt = text.includes('@');
  if (!hasDigit && !hasAt) {
    return [];
  }

  const findings: PiiFinding[] = [];
  const penalty = VIEW_CONFIDENCE_PENALTY[view.id];

  for (const detector of STRUCTURED_DETECTORS) {
    if (detector.requires === 'digit' && !hasDigit) {
      continue;
    }
    if (detector.requires === 'at' && !hasAt) {
      continue;
    }
    const pattern = detector.pattern;
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(text)) !== null) {
      const captured = match[detector.captureGroup];
      if (captured === undefined || captured.length === 0) {
        continue;
      }
      const viewStart = findCaptureStart(match, captured);
      if (detector.entityType === 'IN_AADHAAR' && isInsideUuidTrailingNode(text, viewStart)) {
        continue;
      }
      const viewEnd = viewStart + captured.length;
      const originalSpan = mapViewSpanToOriginal(view, viewStart, viewEnd);
      const hasCue = hasContextCueBefore(text, viewStart, detector.entityType);
      const evaluation = detector.evaluate(captured, hasCue);

      findings.push({
        entityType: detector.entityType,
        start: originalSpan.start,
        end: originalSpan.end,
        confidence: clampConfidence(evaluation.baseConfidence - penalty),
        confidenceTier: evaluation.confidenceTier,
        detectorId: detector.detectorId,
        detectorVersion: PII_ENGINE_VERSION,
        validationStatus: evaluation.validationStatus,
        sensitivity: detector.sensitivity,
        viewId: view.id,
      });
    }
  }

  return findings;
}

/**
 * Reuses the exact structured detector table against a decoded plain ASCII candidate
 * (for bounded Base64/Hex inspection in `obfuscation-detectors.ts`).
 */
export function runStructuredDetectorsOnPlainText(text: string): PiiFinding[] {
  return runDetectorsOnView({ id: 'raw', text, offsets: [], identity: true });
}
