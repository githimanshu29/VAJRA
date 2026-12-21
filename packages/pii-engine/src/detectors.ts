import type {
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

export const PII_ENGINE_VERSION = '0.1.2';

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
  readonly createPattern: () => RegExp;
  readonly captureGroup: number;
  readonly evaluate: (matched: string) => {
    readonly validationStatus: PiiValidationStatus;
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
    createPattern: () =>
      /(?<![A-Za-z0-9])(\d{2}[A-Za-z]{5}\d{4}[A-Za-z][1-9A-Za-z]Z[0-9A-Za-z])(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    evaluate: (matched) =>
      isValidGstin(matched)
        ? { validationStatus: 'valid', baseConfidence: 0.96 }
        : { validationStatus: 'invalid', baseConfidence: 0.35 },
  },
  {
    detectorId: 'vajra.regex.in_pan',
    entityType: 'IN_PAN',
    sensitivity: 'high',
    createPattern: () => /(?<![A-Za-z0-9])([A-Za-z]{5}\d{4}[A-Za-z])(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    evaluate: (matched) =>
      isValidPan(matched)
        ? { validationStatus: 'valid', baseConfidence: 0.95 }
        : { validationStatus: 'invalid', baseConfidence: 0.4 },
  },
  {
    detectorId: 'vajra.regex.in_aadhaar',
    entityType: 'IN_AADHAAR',
    sensitivity: 'restricted',
    createPattern: () => /(?<!\d)([2-9]\d{3}(?:[\s-]\d{4}){2}|[2-9]\d{11})(?!\d)/g,
    captureGroup: 1,
    evaluate: (matched) =>
      isValidAadhaarLike(matched)
        ? { validationStatus: 'valid', baseConfidence: 0.96 }
        : { validationStatus: 'invalid', baseConfidence: 0.35 },
  },
  {
    detectorId: 'vajra.regex.in_ifsc',
    entityType: 'IN_IFSC',
    sensitivity: 'high',
    createPattern: () => /(?<![A-Za-z0-9])([A-Za-z]{4}0[A-Za-z0-9]{6})(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    evaluate: (matched) =>
      isValidIfsc(matched)
        ? { validationStatus: 'valid', baseConfidence: 0.9 }
        : { validationStatus: 'invalid', baseConfidence: 0.3 },
  },
  {
    detectorId: 'vajra.regex.in_bank_account',
    entityType: 'IN_BANK_ACCOUNT',
    sensitivity: 'restricted',
    // Require nearby banking cue word (incl. Hinglish "khata") to curb order-ID false positives.
    createPattern: () =>
      /(?<![A-Za-z])(?:account|acct|a\/c|acc(?:\s*no)?|bank\s*(?:account|acc|a\/c|no)|khata)(?:\s*(?:number|no|num|#))?[\s:=#-]{0,6}(\d{9,18})(?!\d)/gi,
    captureGroup: 1,
    evaluate: () => ({ validationStatus: 'unknown', baseConfidence: 0.78 }),
  },
  {
    detectorId: 'vajra.regex.email',
    entityType: 'EMAIL',
    sensitivity: 'high',
    createPattern: () =>
      /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?![A-Za-z0-9-])/g,
    captureGroup: 1,
    evaluate: () => ({ validationStatus: 'valid', baseConfidence: 0.95 }),
  },
  {
    detectorId: 'vajra.regex.in_upi',
    entityType: 'IN_UPI',
    sensitivity: 'high',
    createPattern: () =>
      new RegExp(
        `(?<![A-Za-z0-9._-])([A-Za-z0-9._-]{2,64}@(?:${UPI_PSP_HANDLES}))(?![A-Za-z0-9-])(?!\\.[A-Za-z0-9])`,
        'gi',
      ),
    captureGroup: 1,
    evaluate: () => ({ validationStatus: 'valid', baseConfidence: 0.88 }),
  },
  {
    detectorId: 'vajra.regex.in_phone',
    entityType: 'IN_PHONE',
    sensitivity: 'high',
    createPattern: () =>
      /(?<![A-Za-z0-9])((?:(?:\+?91[\s-]?)|0)?(?:[6-9]\d{4}[\s-]?\d{5}|[6-9]\d{2}[\s-]\d{3}[\s-]\d{4}|[6-9]\d{9}))(?![A-Za-z0-9])/g,
    captureGroup: 1,
    evaluate: (matched) =>
      isValidIndianPhoneDigits(matched)
        ? { validationStatus: 'valid', baseConfidence: 0.86 }
        : { validationStatus: 'invalid', baseConfidence: 0.3 },
  },
];

function findCaptureStart(match: RegExpExecArray, captureValue: string): number {
  const full = match[0];
  const relativeIndex = full.lastIndexOf(captureValue);
  return relativeIndex >= 0 ? match.index + relativeIndex : match.index;
}

/**
 * Runs all deterministic structured PII detectors against a single inspection view
 * and maps every match back to original UTF-16 offsets without storing raw values.
 */
export function runDetectorsOnView(view: InspectionView): PiiFinding[] {
  const findings: PiiFinding[] = [];
  const penalty = VIEW_CONFIDENCE_PENALTY[view.id];

  for (const detector of STRUCTURED_DETECTORS) {
    const pattern = detector.createPattern();
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(view.text)) !== null) {
      const captured = match[detector.captureGroup];
      if (captured === undefined || captured.length === 0) {
        continue;
      }
      const viewStart = findCaptureStart(match, captured);
      const viewEnd = viewStart + captured.length;
      const originalSpan = mapViewSpanToOriginal(view, viewStart, viewEnd);
      const evaluation = detector.evaluate(captured);

      findings.push({
        entityType: detector.entityType,
        start: originalSpan.start,
        end: originalSpan.end,
        confidence: clampConfidence(evaluation.baseConfidence - penalty),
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
