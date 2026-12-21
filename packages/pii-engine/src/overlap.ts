import type {
  PiiConfidenceTier,
  PiiEntityType,
  PiiFinding,
  PiiSensitivity,
  PiiValidationStatus,
  PiiViewId,
} from '@vajra/shared-types';

const VALIDATION_RANK: Readonly<Record<PiiValidationStatus, number>> = {
  invalid: 0,
  unknown: 1,
  valid: 2,
};

const CONFIDENCE_TIER_RANK: Readonly<Record<PiiConfidenceTier, number>> = {
  possible: 0,
  probable: 1,
  confirmed: 2,
};

const SENSITIVITY_RANK: Readonly<Record<PiiSensitivity, number>> = {
  low: 0,
  high: 1,
  restricted: 2,
};

const VIEW_CLEANLINESS_RANK: Readonly<Record<PiiViewId, number>> = {
  confusable_folded: 0,
  zero_width_stripped: 1,
  nfkc: 2,
  raw: 3,
};

/**
 * Specific entity precedence when findings overlap and validation/sensitivity tie:
 * e.g., IN_GSTIN beats embedded IN_PAN; IN_AADHAAR beats IN_PHONE; EMAIL beats IN_UPI.
 */
const ENTITY_PRECEDENCE: Readonly<Record<PiiEntityType, number>> = {
  IN_GSTIN: 80,
  IN_AADHAAR: 70,
  IN_BANK_ACCOUNT: 65,
  IN_PAN: 60,
  IN_IFSC: 55,
  EMAIL: 50,
  IN_UPI: 45,
  IN_PHONE: 40,
};

function compareCandidates(a: PiiFinding, b: PiiFinding): number {
  const valDiff = VALIDATION_RANK[b.validationStatus] - VALIDATION_RANK[a.validationStatus];
  if (valDiff !== 0) {
    return valDiff;
  }

  const tierDiff = CONFIDENCE_TIER_RANK[b.confidenceTier] - CONFIDENCE_TIER_RANK[a.confidenceTier];
  if (tierDiff !== 0) {
    return tierDiff;
  }

  const sensDiff = SENSITIVITY_RANK[b.sensitivity] - SENSITIVITY_RANK[a.sensitivity];
  if (sensDiff !== 0) {
    return sensDiff;
  }

  const entDiff = ENTITY_PRECEDENCE[b.entityType] - ENTITY_PRECEDENCE[a.entityType];
  if (entDiff !== 0) {
    return entDiff;
  }

  const lenDiff = b.end - b.start - (a.end - a.start);
  if (lenDiff !== 0) {
    return lenDiff;
  }

  const confDiff = b.confidence - a.confidence;
  if (confDiff !== 0) {
    return confDiff;
  }

  const viewDiff = VIEW_CLEANLINESS_RANK[b.viewId] - VIEW_CLEANLINESS_RANK[a.viewId];
  if (viewDiff !== 0) {
    return viewDiff;
  }

  if (a.start !== b.start) {
    return a.start - b.start;
  }
  return a.entityType.localeCompare(b.entityType);
}

function spansOverlap(a: PiiFinding, b: PiiFinding): boolean {
  return a.start < b.end && b.start < a.end;
}

/**
 * Resolves overlapping findings deterministically and returns a pairwise
 * non-overlapping list sorted ascending by original UTF-16 `start` offset.
 */
export function resolveOverlaps(candidates: readonly PiiFinding[]): PiiFinding[] {
  const ordered = [...candidates].sort(compareCandidates);
  const accepted: PiiFinding[] = [];

  for (const candidate of ordered) {
    const overlapsExisting = accepted.some((existing) => spansOverlap(existing, candidate));
    if (!overlapsExisting) {
      accepted.push(candidate);
    }
  }

  return accepted.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
}
