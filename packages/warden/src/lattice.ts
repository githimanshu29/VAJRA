import {
  DECISION_LATTICE_ORDER,
  decisionLevelSchema,
  type DecisionLevel,
} from '@vajra/shared-types';

const LATTICE_RANK: Readonly<Record<DecisionLevel, number>> = {
  ALLOW_UNMODIFIED: 0,
  ALLOW_REDACTED: 1,
  REQUIRE_HUMAN_APPROVAL: 2,
  BLOCK: 3,
};

export function decisionRank(decision: DecisionLevel): number {
  return LATTICE_RANK[decision];
}

/**
 * Compares two security decisions along the monotonic lattice:
 * ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
 *
 * Returns negative if `a` is less restrictive than `b`, 0 if equal,
 * and positive if `a` is more restrictive than `b`.
 */
export function compareDecisions(a: DecisionLevel, b: DecisionLevel): number {
  return decisionRank(a) - decisionRank(b);
}

export function isAtLeastAsRestrictive(candidate: DecisionLevel, baseline: DecisionLevel): boolean {
  return decisionRank(candidate) >= decisionRank(baseline);
}

/**
 * Deterministic lattice join. The result is always >= baseDecision and
 * >= every valid recommendation. Agents may only tighten, never relax.
 */
export function maxRestriction(
  baseDecision: DecisionLevel,
  recommendations: readonly DecisionLevel[] = [],
): DecisionLevel {
  let currentRank = decisionRank(baseDecision);
  for (const recommendation of recommendations) {
    const rank = decisionRank(recommendation);
    if (rank > currentRank) {
      currentRank = rank;
    }
  }
  const resolved = DECISION_LATTICE_ORDER[currentRank];
  return resolved ?? 'BLOCK';
}

export interface MonotonicTighteningResult {
  readonly decision: DecisionLevel;
  readonly rejectedInvalidCount: number;
  readonly failedClosed: boolean;
}

/**
 * Validates untrusted (e.g., future agent) recommendations against the lattice schema.
 * If any recommendation fails validation, Warden fails closed to BLOCK so invalid
 * outputs can never relax or bypass enforcement.
 */
export function applyMonotonicRecommendations(
  baseDecision: DecisionLevel,
  rawRecommendations: readonly unknown[],
): MonotonicTighteningResult {
  const validRecommendations: DecisionLevel[] = [];
  let rejectedInvalidCount = 0;

  for (const raw of rawRecommendations) {
    const parsed = decisionLevelSchema.safeParse(raw);
    if (!parsed.success) {
      rejectedInvalidCount += 1;
      continue;
    }
    validRecommendations.push(parsed.data);
  }

  if (rejectedInvalidCount > 0) {
    return {
      decision: 'BLOCK',
      rejectedInvalidCount,
      failedClosed: true,
    };
  }

  return {
    decision: maxRestriction(baseDecision, validRecommendations),
    rejectedInvalidCount: 0,
    failedClosed: false,
  };
}
