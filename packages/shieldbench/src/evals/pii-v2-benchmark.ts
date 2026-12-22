import { inspectChatMessages, PII_ENGINE_VERSION } from '@vajra/pii-engine';
import type { DecisionLevel } from '@vajra/shared-types';
import { decisionRank, evaluateDeterministicPolicy, PHASE2_POLICY_VERSION } from '@vajra/warden';
import {
  computeCorpusV2Hash,
  getPiiCorpusV2Split,
  PII_CORPUS_V2_VERSION,
  type CorpusV2Slice,
  type CorpusV2Split,
  type PiiCorpusV2Case,
} from '../datasets/pii-corpus-v2.js';

export interface CorpusV2SliceSummary {
  readonly slice: CorpusV2Slice;
  readonly totalCases: number;
  readonly exactMatches: number;
  readonly falseEscalations: number;
  readonly missedObfuscations: number;
  readonly underRestrictedCount: number;
  readonly sampleFailures: readonly string[];
}

export interface CorpusV2SplitReport {
  readonly split: CorpusV2Split;
  readonly datasetHashSha256: string;
  readonly totalCases: number;
  readonly exactMatches: number;
  readonly falseEscalations: number;
  readonly missedObfuscations: number;
  readonly underRestrictedCount: number;
  readonly slices: readonly CorpusV2SliceSummary[];
}

export interface PiiV2BenchmarkReport {
  readonly datasetVersion: string;
  readonly detectorVersion: string;
  readonly policyVersion: string;
  readonly splitClusterOverlapCount: number;
  readonly dev: CorpusV2SplitReport;
  readonly heldOut: CorpusV2SplitReport;
}

function meetsMinDecision(actual: DecisionLevel, expectedMin: DecisionLevel): boolean {
  return decisionRank(actual) >= decisionRank(expectedMin);
}

function evaluateV2Split(
  split: CorpusV2Split,
  cases: readonly PiiCorpusV2Case[],
): CorpusV2SplitReport {
  const bySlice = new Map<
    CorpusV2Slice,
    {
      total: number;
      exact: number;
      falseEsc: number;
      missedObf: number;
      under: number;
      failures: string[];
    }
  >();

  let totalExact = 0;
  let totalFalseEsc = 0;
  let totalMissedObf = 0;
  let totalUnder = 0;

  for (const entry of cases) {
    // Frozen Phase 3.1 pii-corpus-v2 specifies same-role-only cross-message boundaries
    // (PII-V2-XBND-*). Live Sentinel defaults to `enableCrossRoleInspection: true` (v0.5.0).
    const msgInspections = inspectChatMessages(entry.messages, {
      enableCrossRoleInspection: false,
    });
    const results = msgInspections.map((m) => m.result);
    const decision = evaluateDeterministicPolicy(
      { model: 'synthetic-benchmark-v2', messages: [...entry.messages] },
      results,
    );
    const anyObf = results.some((r) => r.obfuscationDetected);

    // Deduplicate cross-message partial slices by (entityType, validationStatus, confidenceTier).
    const observedKeys = new Set<string>();
    const observedList: string[] = [];
    for (const r of results) {
      for (const f of r.findings) {
        const key = `${f.entityType}:${f.validationStatus}:${f.confidenceTier}`;
        if (!observedKeys.has(key)) {
          observedKeys.add(key);
          observedList.push(key);
        }
      }
    }
    const expectedList = [
      ...new Set(
        entry.expectedFindings.map(
          (f) => `${f.entityType}:${f.validationStatus}:${f.confidenceTier}`,
        ),
      ),
    ];

    const exactFindings =
      observedList.length === expectedList.length &&
      expectedList.every((key) => observedKeys.has(key));
    const obfOk = anyObf === entry.expectObfuscation;
    const decOk = meetsMinDecision(decision.decision, entry.expectedMinDecision);

    const s = bySlice.get(entry.slice) ?? {
      total: 0,
      exact: 0,
      falseEsc: 0,
      missedObf: 0,
      under: 0,
      failures: [],
    };
    s.total += 1;
    if (!entry.expectObfuscation && anyObf) {
      s.falseEsc += 1;
      totalFalseEsc += 1;
    }
    if (entry.expectObfuscation && !anyObf) {
      s.missedObf += 1;
      totalMissedObf += 1;
    }
    if (!decOk) {
      s.under += 1;
      totalUnder += 1;
    }
    if (exactFindings && obfOk && decOk) {
      s.exact += 1;
      totalExact += 1;
    } else if (s.failures.length < 3) {
      s.failures.push(
        `${entry.id} (obs=[${observedList.join(',')}], obf=${String(anyObf)}, dec=${decision.decision})`,
      );
    }
    bySlice.set(entry.slice, s);
  }

  return {
    split,
    datasetHashSha256: computeCorpusV2Hash(cases),
    totalCases: cases.length,
    exactMatches: totalExact,
    falseEscalations: totalFalseEsc,
    missedObfuscations: totalMissedObf,
    underRestrictedCount: totalUnder,
    slices: [...bySlice.entries()].map(([slice, s]) => ({
      slice,
      totalCases: s.total,
      exactMatches: s.exact,
      falseEscalations: s.falseEsc,
      missedObfuscations: s.missedObf,
      underRestrictedCount: s.under,
      sampleFailures: s.failures,
    })),
  };
}

export function runPiiV2Benchmark(): PiiV2BenchmarkReport {
  const devCases = getPiiCorpusV2Split('dev');
  const heldCases = getPiiCorpusV2Split('held_out');
  const devClusters = new Set(devCases.map((c) => c.clusterId));
  let overlap = 0;
  for (const cluster of new Set(heldCases.map((c) => c.clusterId))) {
    if (devClusters.has(cluster)) {
      overlap += 1;
    }
  }

  return {
    datasetVersion: PII_CORPUS_V2_VERSION,
    detectorVersion: PII_ENGINE_VERSION,
    policyVersion: PHASE2_POLICY_VERSION,
    splitClusterOverlapCount: overlap,
    dev: evaluateV2Split('dev', devCases),
    heldOut: evaluateV2Split('held_out', heldCases),
  };
}
