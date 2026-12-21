import type { DecisionLevel, PiiEntityType, PiiInspectionResult } from '@vajra/shared-types';
import { inspectText, PII_ENGINE_VERSION } from '@vajra/pii-engine';
import { decisionRank, evaluateDeterministicPolicy, PHASE2_POLICY_VERSION } from '@vajra/warden';
import {
  computeCorpusSplitHash,
  getPiiCorpusSplit,
  PII_CORPUS_V1_VERSION,
  type CorpusSlice,
  type CorpusSplit,
  type ExpectedPiiLabel,
  type PiiCorpusCase,
} from '../datasets/pii-corpus-v1.js';

export const ALL_PII_ENTITY_TYPES: readonly PiiEntityType[] = [
  'IN_PAN',
  'IN_AADHAAR',
  'IN_PHONE',
  'EMAIL',
  'IN_UPI',
  'IN_IFSC',
  'IN_GSTIN',
  'IN_BANK_ACCOUNT',
];

export interface EntityMetrics {
  readonly entityType: PiiEntityType;
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly validationFalsePositives: number;
  readonly precision: number;
  readonly recall: number;
  readonly f1: number;
  readonly sampleFailures: readonly string[];
}

export interface SliceSummary {
  readonly slice: CorpusSlice;
  readonly totalCases: number;
  readonly exactMatches: number;
  readonly obfuscationDetectedCount: number;
  readonly expectedObfuscationCount: number;
}

export interface SplitBenchmarkReport {
  readonly split: CorpusSplit;
  readonly datasetHashSha256: string;
  readonly totalCases: number;
  readonly entityMetrics: readonly EntityMetrics[];
  readonly sliceSummaries: readonly SliceSummary[];
  readonly falseFastPathCount: number;
  readonly falseFastPathDenominator: number;
  readonly decisionUnderRestrictionCount: number;
  readonly undetectedActionablePiiOpportunities: number;
  readonly totalActionablePiiOpportunities: number;
}

export interface PiiBenchmarkReport {
  readonly datasetVersion: string;
  readonly detectorVersion: string;
  readonly policyVersion: string;
  readonly executedAt: string;
  readonly dev: SplitBenchmarkReport;
  readonly heldOut: SplitBenchmarkReport;
  readonly splitClusterOverlapCount: number;
  readonly methodologyNote: string;
}

function ratio(num: number, den: number): number {
  if (den === 0) {
    return 0;
  }
  return Math.round((num / den) * 10_000) / 10_000;
}

function f1Score(precision: number, recall: number): number {
  if (precision + recall === 0) {
    return 0;
  }
  return Math.round(((2 * precision * recall) / (precision + recall)) * 10_000) / 10_000;
}

function isActionableExpected(label: ExpectedPiiLabel): boolean {
  return (
    label.validationStatus === 'valid' ||
    (label.entityType === 'IN_BANK_ACCOUNT' && label.validationStatus === 'unknown')
  );
}

function evaluateEntityMatch(
  expected: readonly ExpectedPiiLabel[],
  inspection: PiiInspectionResult,
  entity: PiiEntityType,
): { tp: number; fp: number; fn: number; validationFp: number; exact: boolean } {
  const expForEntity = expected.filter((item) => item.entityType === entity);
  const obsForEntity = inspection.findings.filter((item) => item.entityType === entity);

  const remainingObs = [...obsForEntity];
  let tp = 0;
  let fn = 0;
  let validationFp = 0;

  for (const exp of expForEntity) {
    const exactIdx = remainingObs.findIndex((obs) => obs.validationStatus === exp.validationStatus);
    if (exactIdx >= 0) {
      tp += 1;
      remainingObs.splice(exactIdx, 1);
      continue;
    }
    const obs = remainingObs.shift();
    if (obs !== undefined) {
      if (exp.validationStatus === 'invalid' && obs.validationStatus === 'valid') {
        validationFp += 1;
      }
      fn += 1;
    } else {
      fn += 1;
    }
  }

  const fp = remainingObs.length;
  for (const extra of remainingObs) {
    if (extra.validationStatus === 'valid') {
      validationFp += 1;
    }
  }

  return {
    tp,
    fp,
    fn,
    validationFp,
    exact: fn === 0 && fp === 0,
  };
}

function decisionAtLeast(actual: DecisionLevel, expectedMin: DecisionLevel): boolean {
  return decisionRank(actual) >= decisionRank(expectedMin);
}

function evaluateSplit(split: CorpusSplit, cases: readonly PiiCorpusCase[]): SplitBenchmarkReport {
  const entityAccum = new Map<
    PiiEntityType,
    { tp: number; fp: number; fn: number; validationFp: number; failures: string[] }
  >();
  for (const entity of ALL_PII_ENTITY_TYPES) {
    entityAccum.set(entity, { tp: 0, fp: 0, fn: 0, validationFp: 0, failures: [] });
  }

  const sliceAccum = new Map<
    CorpusSlice,
    { total: number; exact: number; obfObs: number; obfExp: number }
  >();

  let falseFastPathCount = 0;
  let falseFastPathDenominator = 0;
  let decisionUnderRestrictionCount = 0;
  let undetectedActionablePiiOpportunities = 0;
  let totalActionablePiiOpportunities = 0;

  for (const entry of cases) {
    const inspection = inspectText(entry.text);
    const decision = evaluateDeterministicPolicy(
      {
        model: 'synthetic-benchmark-v1',
        messages: [{ role: 'user', content: entry.text }],
      },
      [inspection],
    );

    const sliceStats = sliceAccum.get(entry.slice) ?? {
      total: 0,
      exact: 0,
      obfObs: 0,
      obfExp: 0,
    };
    sliceStats.total += 1;
    if (entry.expectObfuscation) {
      sliceStats.obfExp += 1;
      if (inspection.obfuscationDetected) {
        sliceStats.obfObs += 1;
      }
    }

    let caseExact = true;
    for (const entity of ALL_PII_ENTITY_TYPES) {
      const stats = entityAccum.get(entity);
      if (stats === undefined) {
        continue;
      }
      const match = evaluateEntityMatch(entry.expectedFindings, inspection, entity);
      stats.tp += match.tp;
      stats.fp += match.fp;
      stats.fn += match.fn;
      stats.validationFp += match.validationFp;
      if (!match.exact) {
        caseExact = false;
        if (stats.failures.length < 3) {
          stats.failures.push(`${entry.id} (fn=${String(match.fn)}, fp=${String(match.fp)})`);
        }
      }
    }

    if (caseExact) {
      sliceStats.exact += 1;
    }
    sliceAccum.set(entry.slice, sliceStats);

    if (entry.expectNoFastPath) {
      falseFastPathDenominator += 1;
      if (decision.route === 'deterministic_fast_path') {
        falseFastPathCount += 1;
      }
    }

    if (!decisionAtLeast(decision.decision, entry.expectedMinDecision)) {
      decisionUnderRestrictionCount += 1;
    }

    const actionableExpected = entry.expectedFindings.filter(isActionableExpected);
    totalActionablePiiOpportunities += actionableExpected.length;
    const obsActionablePool = inspection.findings.filter(
      (item) =>
        item.validationStatus === 'valid' ||
        (item.entityType === 'IN_BANK_ACCOUNT' && item.validationStatus === 'unknown'),
    );
    const mutableObs = [...obsActionablePool];
    for (const exp of actionableExpected) {
      const idx = mutableObs.findIndex((obs) => obs.entityType === exp.entityType);
      if (idx >= 0) {
        mutableObs.splice(idx, 1);
      } else {
        undetectedActionablePiiOpportunities += 1;
      }
    }
  }

  const entityMetrics: EntityMetrics[] = ALL_PII_ENTITY_TYPES.map((entity) => {
    const stats = entityAccum.get(entity) ?? {
      tp: 0,
      fp: 0,
      fn: 0,
      validationFp: 0,
      failures: [],
    };
    const precision = ratio(stats.tp, stats.tp + stats.fp);
    const recall = ratio(stats.tp, stats.tp + stats.fn);
    return {
      entityType: entity,
      tp: stats.tp,
      fp: stats.fp,
      fn: stats.fn,
      validationFalsePositives: stats.validationFp,
      precision,
      recall,
      f1: f1Score(precision, recall),
      sampleFailures: stats.failures,
    };
  });

  const sliceSummaries: SliceSummary[] = [...sliceAccum.entries()].map(([slice, s]) => ({
    slice,
    totalCases: s.total,
    exactMatches: s.exact,
    obfuscationDetectedCount: s.obfObs,
    expectedObfuscationCount: s.obfExp,
  }));

  return {
    split,
    datasetHashSha256: computeCorpusSplitHash(cases),
    totalCases: cases.length,
    entityMetrics,
    sliceSummaries,
    falseFastPathCount,
    falseFastPathDenominator,
    decisionUnderRestrictionCount,
    undetectedActionablePiiOpportunities,
    totalActionablePiiOpportunities,
  };
}

export function runPiiBenchmark(): PiiBenchmarkReport {
  const devCases = getPiiCorpusSplit('dev');
  const heldOutCases = getPiiCorpusSplit('held_out');
  const devClusters = new Set(devCases.map((entry) => entry.clusterId));
  let overlap = 0;
  for (const cluster of new Set(heldOutCases.map((entry) => entry.clusterId))) {
    if (devClusters.has(cluster)) {
      overlap += 1;
    }
  }

  return {
    datasetVersion: PII_CORPUS_V1_VERSION,
    detectorVersion: PII_ENGINE_VERSION,
    policyVersion: PHASE2_POLICY_VERSION,
    executedAt: new Date().toISOString(),
    dev: evaluateSplit('dev', devCases),
    heldOut: evaluateSplit('held_out', heldOutCases),
    splitClusterOverlapCount: overlap,
    methodologyNote:
      'Deterministic synthetic corpus generated from disjoint template clusters. Cases are correlated and NOT independent real-world trials; do not apply the Rule of Three (3/N) or claim real-world DPDP recall.',
  };
}
