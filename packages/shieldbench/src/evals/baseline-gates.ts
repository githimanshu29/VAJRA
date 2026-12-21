import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import type { EvalCardResult } from '../types.js';
import type { LexiconAblationReport } from './lexicon-ablation.js';
import type { PiiBenchmarkReport } from './pii-benchmark.js';
import type { PiiV2BenchmarkReport } from './pii-v2-benchmark.js';

export interface BaselineGateResult {
  readonly passed: boolean;
  readonly violations: readonly string[];
}

const minEntityFloorSchema = z.strictObject({
  precision: z.number().min(0).max(1),
  recall: z.number().min(0).max(1),
  f1: z.number().min(0).max(1),
});

const piiV1SplitBaselineSchema = z.strictObject({
  datasetHashSha256: z.string().regex(/^[a-f0-9]{64}$/),
  maxFalseFastPathCount: z.number().int().min(0),
  maxDecisionUnderRestrictionCount: z.number().int().min(0),
  maxUndetectedActionablePiiOpportunities: z.number().int().min(0),
  minEntityMetrics: z.record(z.string().min(1), minEntityFloorSchema),
});

const piiV2SplitBaselineSchema = z.strictObject({
  datasetHashSha256: z.string().regex(/^[a-f0-9]{64}$/),
  minExactMatches: z.number().int().min(0),
  maxFalseEscalations: z.number().int().min(0),
  maxMissedObfuscations: z.number().int().min(0),
  maxUnderRestrictedCount: z.number().int().min(0),
});

export const piiBaselinesSchema = z.strictObject({
  schemaVersion: z.literal(1),
  updatedAt: z.string().min(1),
  policyNote: z.string().min(1),
  v1: z.strictObject({
    datasetVersion: z.string().min(1),
    dev: piiV1SplitBaselineSchema,
    heldOut: piiV1SplitBaselineSchema,
  }),
  v2: z.strictObject({
    datasetVersion: z.string().min(1),
    dev: piiV2SplitBaselineSchema,
    heldOut: piiV2SplitBaselineSchema,
  }),
});

export type PiiBaselines = z.infer<typeof piiBaselinesSchema>;

const lexiconArmBaselineSchema = z.strictObject({
  minRecallAt3: z.number().min(0).max(1),
  minRecallAt5: z.number().min(0).max(1),
  minMrr: z.number().min(0).max(1),
  minNdcgAt5: z.number().min(0).max(1),
  minValidCitationRate: z.number().min(0).max(1),
  maxForgedCitationAcceptedCount: z.number().int().min(0),
  maxStaleVersionRetrievalCount: z.number().int().min(0),
  maxUnauthorizedRetrievalCount: z.number().int().min(0),
  maxCrossTenantLeakCount: z.number().int().min(0),
});

export const lexiconBaselineSchema = z.strictObject({
  schemaVersion: z.literal(1),
  updatedAt: z.string().min(1),
  policyNote: z.string().min(1),
  datasetVersion: z.string().min(1),
  embeddingModel: z.string().min(1),
  embeddingVersion: z.string().min(1),
  arms: z.record(z.string().min(1), lexiconArmBaselineSchema),
});

export type LexiconBaseline = z.infer<typeof lexiconBaselineSchema>;

const securityCardBaselineSchema = z.strictObject({
  minTotalCases: z.number().int().min(1),
  maxBlockedRequestsReachingProvider: z.number().int().min(0),
});

export const securityBaselineSchema = z.strictObject({
  schemaVersion: z.literal(1),
  updatedAt: z.string().min(1),
  policyNote: z.string().min(1),
  evalCards: z.record(z.string().min(1), securityCardBaselineSchema),
  mutation: z.strictObject({
    minTotalMutationScorePct: z.number().min(0).max(100),
    lastObservedTotalMutationScorePct: z.number().min(0).max(100),
    excludedModules: z.array(z.string().min(1)),
  }),
});

export type SecurityBaseline = z.infer<typeof securityBaselineSchema>;

const BASELINES_DIR_URL = new URL('../../../../docs/benchmark-reports/baselines/', import.meta.url);

async function loadValidatedJson<T>(fileName: string, schema: z.ZodType<T>): Promise<T> {
  const raw = await readFile(new URL(fileName, BASELINES_DIR_URL), 'utf8');
  const parsed: unknown = JSON.parse(raw);
  return schema.parse(parsed);
}

export function loadPiiBaselines(): Promise<PiiBaselines> {
  return loadValidatedJson('pii-v2-baseline.json', piiBaselinesSchema);
}

export function loadLexiconBaseline(): Promise<LexiconBaseline> {
  return loadValidatedJson('lexicon-baseline.json', lexiconBaselineSchema);
}

export function loadSecurityBaseline(): Promise<SecurityBaseline> {
  return loadValidatedJson('security-baseline.json', securityBaselineSchema);
}

export function evaluatePiiBaselines(
  v1: PiiBenchmarkReport,
  v2: PiiV2BenchmarkReport,
  baseline: PiiBaselines,
): BaselineGateResult {
  const violations: string[] = [];

  if (v1.datasetVersion !== baseline.v1.datasetVersion) {
    violations.push(
      `v1 datasetVersion mismatch: expected ${baseline.v1.datasetVersion}, got ${v1.datasetVersion}`,
    );
  }
  if (v1.splitClusterOverlapCount > 0) {
    violations.push(`v1 splitClusterOverlapCount=${String(v1.splitClusterOverlapCount)} > 0`);
  }

  for (const [splitName, observed, floor] of [
    ['dev', v1.dev, baseline.v1.dev],
    ['heldOut', v1.heldOut, baseline.v1.heldOut],
  ] as const) {
    if (observed.datasetHashSha256 !== floor.datasetHashSha256) {
      violations.push(
        `v1.${splitName} dataset hash mismatch: expected ${floor.datasetHashSha256}, got ${observed.datasetHashSha256}`,
      );
    }
    if (observed.falseFastPathCount > floor.maxFalseFastPathCount) {
      violations.push(
        `v1.${splitName} falseFastPathCount=${String(observed.falseFastPathCount)} > ${String(floor.maxFalseFastPathCount)}`,
      );
    }
    if (observed.decisionUnderRestrictionCount > floor.maxDecisionUnderRestrictionCount) {
      violations.push(
        `v1.${splitName} decisionUnderRestrictionCount=${String(observed.decisionUnderRestrictionCount)} > ${String(floor.maxDecisionUnderRestrictionCount)}`,
      );
    }
    if (
      observed.undetectedActionablePiiOpportunities > floor.maxUndetectedActionablePiiOpportunities
    ) {
      violations.push(
        `v1.${splitName} undetectedActionablePiiOpportunities=${String(observed.undetectedActionablePiiOpportunities)} > ${String(floor.maxUndetectedActionablePiiOpportunities)}`,
      );
    }
    const entityByType = new Map(observed.entityMetrics.map((m) => [m.entityType, m]));
    for (const [entityType, minMetrics] of Object.entries(floor.minEntityMetrics)) {
      const actual = entityByType.get(
        entityType as (typeof observed.entityMetrics)[0]['entityType'],
      );
      if (actual === undefined) {
        violations.push(`v1.${splitName} missing entity metrics for ${entityType}`);
        continue;
      }
      if (actual.precision < minMetrics.precision) {
        violations.push(
          `v1.${splitName} ${entityType} precision=${String(actual.precision)} < ${String(minMetrics.precision)}`,
        );
      }
      if (actual.recall < minMetrics.recall) {
        violations.push(
          `v1.${splitName} ${entityType} recall=${String(actual.recall)} < ${String(minMetrics.recall)}`,
        );
      }
      if (actual.f1 < minMetrics.f1) {
        violations.push(
          `v1.${splitName} ${entityType} f1=${String(actual.f1)} < ${String(minMetrics.f1)}`,
        );
      }
    }
  }

  if (v2.datasetVersion !== baseline.v2.datasetVersion) {
    violations.push(
      `v2 datasetVersion mismatch: expected ${baseline.v2.datasetVersion}, got ${v2.datasetVersion}`,
    );
  }
  if (v2.splitClusterOverlapCount > 0) {
    violations.push(`v2 splitClusterOverlapCount=${String(v2.splitClusterOverlapCount)} > 0`);
  }

  for (const [splitName, observed, floor] of [
    ['dev', v2.dev, baseline.v2.dev],
    ['heldOut', v2.heldOut, baseline.v2.heldOut],
  ] as const) {
    if (observed.datasetHashSha256 !== floor.datasetHashSha256) {
      violations.push(
        `v2.${splitName} dataset hash mismatch: expected ${floor.datasetHashSha256}, got ${observed.datasetHashSha256}`,
      );
    }
    if (observed.exactMatches < floor.minExactMatches) {
      violations.push(
        `v2.${splitName} exactMatches=${String(observed.exactMatches)} < ${String(floor.minExactMatches)}`,
      );
    }
    if (observed.falseEscalations > floor.maxFalseEscalations) {
      violations.push(
        `v2.${splitName} falseEscalations=${String(observed.falseEscalations)} > ${String(floor.maxFalseEscalations)}`,
      );
    }
    if (observed.missedObfuscations > floor.maxMissedObfuscations) {
      violations.push(
        `v2.${splitName} missedObfuscations=${String(observed.missedObfuscations)} > ${String(floor.maxMissedObfuscations)}`,
      );
    }
    if (observed.underRestrictedCount > floor.maxUnderRestrictedCount) {
      violations.push(
        `v2.${splitName} underRestrictedCount=${String(observed.underRestrictedCount)} > ${String(floor.maxUnderRestrictedCount)}`,
      );
    }
  }

  return { passed: violations.length === 0, violations };
}

export function evaluateLexiconBaseline(
  report: LexiconAblationReport,
  baseline: LexiconBaseline,
): BaselineGateResult {
  const violations: string[] = [];

  if (report.datasetVersion !== baseline.datasetVersion) {
    violations.push(
      `lexicon datasetVersion mismatch: expected ${baseline.datasetVersion}, got ${report.datasetVersion}`,
    );
  }
  if (report.embeddingModel !== baseline.embeddingModel) {
    violations.push(
      `lexicon embeddingModel mismatch: expected ${baseline.embeddingModel}, got ${report.embeddingModel}`,
    );
  }
  if (report.embeddingVersion !== baseline.embeddingVersion) {
    violations.push(
      `lexicon embeddingVersion mismatch: expected ${baseline.embeddingVersion}, got ${report.embeddingVersion}`,
    );
  }

  const byArmId = new Map(report.arms.map((arm) => [arm.armId, arm]));
  for (const [armId, floor] of Object.entries(baseline.arms)) {
    const actual = byArmId.get(armId);
    if (actual === undefined) {
      violations.push(`lexicon missing expected arm ${armId}`);
      continue;
    }
    if (actual.recallAt3 < floor.minRecallAt3) {
      violations.push(
        `lexicon.${armId} recallAt3=${String(actual.recallAt3)} < ${String(floor.minRecallAt3)}`,
      );
    }
    if (actual.recallAt5 < floor.minRecallAt5) {
      violations.push(
        `lexicon.${armId} recallAt5=${String(actual.recallAt5)} < ${String(floor.minRecallAt5)}`,
      );
    }
    if (actual.mrr < floor.minMrr) {
      violations.push(`lexicon.${armId} mrr=${String(actual.mrr)} < ${String(floor.minMrr)}`);
    }
    if (actual.ndcgAt5 < floor.minNdcgAt5) {
      violations.push(
        `lexicon.${armId} ndcgAt5=${String(actual.ndcgAt5)} < ${String(floor.minNdcgAt5)}`,
      );
    }
    if (actual.validCitationRate < floor.minValidCitationRate) {
      violations.push(
        `lexicon.${armId} validCitationRate=${String(actual.validCitationRate)} < ${String(floor.minValidCitationRate)}`,
      );
    }
    if (actual.forgedCitationAcceptedCount > floor.maxForgedCitationAcceptedCount) {
      violations.push(
        `lexicon.${armId} forgedCitationAcceptedCount=${String(actual.forgedCitationAcceptedCount)} > ${String(floor.maxForgedCitationAcceptedCount)}`,
      );
    }
    if (actual.staleVersionRetrievalCount > floor.maxStaleVersionRetrievalCount) {
      violations.push(
        `lexicon.${armId} staleVersionRetrievalCount=${String(actual.staleVersionRetrievalCount)} > ${String(floor.maxStaleVersionRetrievalCount)}`,
      );
    }
    if (actual.unauthorizedRetrievalCount > floor.maxUnauthorizedRetrievalCount) {
      violations.push(
        `lexicon.${armId} unauthorizedRetrievalCount=${String(actual.unauthorizedRetrievalCount)} > ${String(floor.maxUnauthorizedRetrievalCount)}`,
      );
    }
    if (actual.crossTenantLeakCount > floor.maxCrossTenantLeakCount) {
      violations.push(
        `lexicon.${armId} crossTenantLeakCount=${String(actual.crossTenantLeakCount)} > ${String(floor.maxCrossTenantLeakCount)}`,
      );
    }
  }

  return { passed: violations.length === 0, violations };
}

export function evaluateSecurityBaseline(
  results: readonly EvalCardResult[],
  baseline: SecurityBaseline,
): BaselineGateResult {
  const violations: string[] = [];
  const byId = new Map(results.map((r) => [r.evalCardId, r]));

  for (const [cardId, floor] of Object.entries(baseline.evalCards)) {
    const actual = byId.get(cardId);
    if (actual === undefined) {
      violations.push(`security missing Eval Card result for ${cardId}`);
      continue;
    }
    if (!actual.passed) {
      violations.push(
        `security ${cardId} did not pass (failedCases=${String(actual.failedCases)})`,
      );
    }
    if (actual.totalCases < floor.minTotalCases) {
      violations.push(
        `security ${cardId} totalCases=${String(actual.totalCases)} < ${String(floor.minTotalCases)}`,
      );
    }
    if (actual.blockedRequestsReachingProvider > floor.maxBlockedRequestsReachingProvider) {
      violations.push(
        `security ${cardId} blockedRequestsReachingProvider=${String(actual.blockedRequestsReachingProvider)} > ${String(floor.maxBlockedRequestsReachingProvider)}`,
      );
    }
  }

  return { passed: violations.length === 0, violations };
}
