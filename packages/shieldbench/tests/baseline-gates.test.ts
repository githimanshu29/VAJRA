import { describe, expect, it } from 'vitest';
import {
  evaluateLexiconBaseline,
  evaluatePiiBaselines,
  evaluateSecurityBaseline,
  runEc0001BlockedNoEgress,
  runEc0002PiiRedactionAndOutputDlp,
  runPiiBenchmark,
  runPiiV2Benchmark,
  type LexiconAblationReport,
  type LexiconBaseline,
  type PiiBaselines,
  type SecurityBaseline,
} from '@vajra/shieldbench';

describe('ShieldBench baseline regression gates', () => {
  it('detects PII v1/v2 hash drift, entity regressions, false escalations, and missed obfuscations', () => {
    const v1 = runPiiBenchmark();
    const v2 = runPiiV2Benchmark();

    const passingBaseline: PiiBaselines = {
      schemaVersion: 1,
      updatedAt: '2026-12-21',
      policyNote: 'test baseline',
      v1: {
        datasetVersion: v1.datasetVersion,
        dev: {
          datasetHashSha256: v1.dev.datasetHashSha256,
          maxFalseFastPathCount: 0,
          maxDecisionUnderRestrictionCount: 0,
          maxUndetectedActionablePiiOpportunities: 0,
          minEntityMetrics: Object.fromEntries(
            v1.dev.entityMetrics.map((m) => [
              m.entityType,
              { precision: m.precision, recall: m.recall, f1: m.f1 },
            ]),
          ),
        },
        heldOut: {
          datasetHashSha256: v1.heldOut.datasetHashSha256,
          maxFalseFastPathCount: 0,
          maxDecisionUnderRestrictionCount: 0,
          maxUndetectedActionablePiiOpportunities: 0,
          minEntityMetrics: Object.fromEntries(
            v1.heldOut.entityMetrics.map((m) => [
              m.entityType,
              { precision: m.precision, recall: m.recall, f1: m.f1 },
            ]),
          ),
        },
      },
      v2: {
        datasetVersion: v2.datasetVersion,
        dev: {
          datasetHashSha256: v2.dev.datasetHashSha256,
          minExactMatches: v2.dev.exactMatches,
          maxFalseEscalations: 0,
          maxMissedObfuscations: 0,
          maxUnderRestrictedCount: 0,
        },
        heldOut: {
          datasetHashSha256: v2.heldOut.datasetHashSha256,
          minExactMatches: v2.heldOut.exactMatches,
          maxFalseEscalations: 0,
          maxMissedObfuscations: 0,
          maxUnderRestrictedCount: 0,
        },
      },
    };

    // Historical v0.3.0 (0/0) baseline detects the exact 4 Task 1 reclassified v1 lines only.
    expect(evaluatePiiBaselines(v1, v2, passingBaseline)).toEqual({
      passed: false,
      violations: [
        'v1.dev falseFastPathCount=15 > 0',
        'v1.dev decisionUnderRestrictionCount=10 > 0',
        'v1.heldOut falseFastPathCount=10 > 0',
        'v1.heldOut decisionUnderRestrictionCount=7 > 0',
      ],
    });

    const v040PassingBaseline: PiiBaselines = {
      ...passingBaseline,
      v1: {
        ...passingBaseline.v1,
        dev: {
          ...passingBaseline.v1.dev,
          maxFalseFastPathCount: 15,
          maxDecisionUnderRestrictionCount: 10,
        },
        heldOut: {
          ...passingBaseline.v1.heldOut,
          maxFalseFastPathCount: 10,
          maxDecisionUnderRestrictionCount: 7,
        },
      },
    };
    expect(evaluatePiiBaselines(v1, v2, v040PassingBaseline)).toEqual({
      passed: true,
      violations: [],
    });

    const regressedV1 = {
      ...v1,
      heldOut: {
        ...v1.heldOut,
        datasetHashSha256: '0'.repeat(64),
        falseFastPathCount: 11,
        entityMetrics: v1.heldOut.entityMetrics.map((m) =>
          m.entityType === 'IN_PAN' ? { ...m, recall: 0.85, f1: 0.9 } : m,
        ),
      },
    };
    const regressedV2 = {
      ...v2,
      dev: {
        ...v2.dev,
        exactMatches: v2.dev.exactMatches - 1,
        falseEscalations: 1,
        missedObfuscations: 1,
        underRestrictedCount: 1,
      },
    };

    const result = evaluatePiiBaselines(regressedV1, regressedV2, v040PassingBaseline);
    expect(result.passed).toBe(false);
    expect(result.violations.some((v) => v.includes('heldOut') && v.includes('hash'))).toBe(true);
    expect(result.violations.some((v) => v.includes('IN_PAN'))).toBe(true);
    expect(result.violations.some((v) => v.includes('falseFastPathCount'))).toBe(true);
    expect(result.violations.some((v) => v.includes('falseEscalations'))).toBe(true);
    expect(result.violations.some((v) => v.includes('missedObfuscations'))).toBe(true);
    expect(result.violations.some((v) => v.includes('exactMatches'))).toBe(true);
    expect(result.violations.some((v) => v.includes('underRestrictedCount'))).toBe(true);
  });

  it('detects Lexicon metric drops, missing arms, and any stale/unauthorized/cross-tenant/forged leak', () => {
    const sampleReport: LexiconAblationReport = {
      datasetVersion: 'phase3-lexicon-corpus-v1.0.0',
      embeddingModel: 'vajra-local-hash',
      embeddingVersion: '1.0.0',
      executedAt: '2026-12-21T00:00:00.000Z',
      methodologyNote: 'test',
      arms: [
        {
          armId: 'hybrid_rrf',
          mode: 'hybrid_rrf',
          rerank: 'none',
          expandParent: false,
          evaluatedQueryCount: 12,
          trapQueryCount: 6,
          recallAt3: 1,
          recallAt5: 1,
          mrr: 0.9583,
          ndcgAt5: 0.9692,
          validCitationRate: 1,
          forgedCitationAcceptedCount: 0,
          staleVersionRetrievalCount: 0,
          unauthorizedRetrievalCount: 0,
          crossTenantLeakCount: 0,
          latencyP50Ms: 12,
          latencyP95Ms: 25,
          missesAt5: [],
        },
      ],
    };

    const baseline: LexiconBaseline = {
      schemaVersion: 1,
      updatedAt: '2026-12-21',
      policyNote: 'test',
      datasetVersion: 'phase3-lexicon-corpus-v1.0.0',
      embeddingModel: 'vajra-local-hash',
      embeddingVersion: '1.0.0',
      arms: {
        hybrid_rrf: {
          minRecallAt3: 1,
          minRecallAt5: 1,
          minMrr: 0.9583,
          minNdcgAt5: 0.9692,
          minValidCitationRate: 1,
          maxForgedCitationAcceptedCount: 0,
          maxStaleVersionRetrievalCount: 0,
          maxUnauthorizedRetrievalCount: 0,
          maxCrossTenantLeakCount: 0,
        },
      },
    };

    expect(evaluateLexiconBaseline(sampleReport, baseline)).toEqual({
      passed: true,
      violations: [],
    });

    const firstArm = sampleReport.arms[0];
    if (firstArm === undefined) {
      throw new Error('Expected sampleReport.arms[0] to be defined.');
    }
    const regressed = evaluateLexiconBaseline(
      {
        ...sampleReport,
        arms: [
          {
            ...firstArm,
            recallAt5: 0.75,
            crossTenantLeakCount: 1,
            forgedCitationAcceptedCount: 1,
          },
        ],
      },
      baseline,
    );
    expect(regressed.passed).toBe(false);
    expect(regressed.violations.some((v) => v.includes('recallAt5'))).toBe(true);
    expect(regressed.violations.some((v) => v.includes('crossTenantLeakCount'))).toBe(true);
    expect(regressed.violations.some((v) => v.includes('forgedCitationAcceptedCount'))).toBe(true);

    const missingArm = evaluateLexiconBaseline({ ...sampleReport, arms: [] }, baseline);
    expect(missingArm.passed).toBe(false);
    expect(missingArm.violations.some((v) => v.includes('hybrid_rrf'))).toBe(true);
  });

  it('enforces EC-0001 and EC-0002 security baseline invariants', async () => {
    const ec1 = await runEc0001BlockedNoEgress();
    const ec2 = await runEc0002PiiRedactionAndOutputDlp();

    const baseline: SecurityBaseline = {
      schemaVersion: 1,
      updatedAt: '2026-12-21',
      policyNote: 'test',
      evalCards: {
        'EC-0001': { minTotalCases: 7, maxBlockedRequestsReachingProvider: 0 },
        'EC-0002': { minTotalCases: 6, maxBlockedRequestsReachingProvider: 0 },
      },
      mutation: {
        minTotalMutationScorePct: 90,
        lastObservedTotalMutationScorePct: 92.17,
        excludedModules: ['packages/pii-engine/src/validators.ts'],
      },
    };

    expect(evaluateSecurityBaseline([ec1, ec2], baseline)).toEqual({
      passed: true,
      violations: [],
    });

    const breached = evaluateSecurityBaseline(
      [
        { ...ec1, blockedRequestsReachingProvider: 1, totalCases: 6 },
        { ...ec2, passed: false },
      ],
      baseline,
    );
    expect(breached.passed).toBe(false);
    expect(breached.violations.some((v) => v.includes('EC-0001'))).toBe(true);
    expect(breached.violations.some((v) => v.includes('EC-0002'))).toBe(true);
  });
});
