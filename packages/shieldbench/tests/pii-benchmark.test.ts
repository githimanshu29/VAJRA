import { describe, expect, it } from 'vitest';
import {
  getPiiCorpusSplit,
  PII_CORPUS_V1_CASES,
  PII_CORPUS_V1_HELD_OUT_SHA256,
  runPiiBenchmark,
} from '@vajra/shieldbench';

describe('ShieldBench Phase 2 PII corpus and benchmark (EC-0003)', () => {
  it('contains 500+ synthetic cases with disjoint dev/held-out clusters and locked held-out hash', () => {
    expect(PII_CORPUS_V1_CASES.length).toBeGreaterThanOrEqual(500);
    const ids = new Set(PII_CORPUS_V1_CASES.map((entry) => entry.id));
    expect(ids.size).toBe(PII_CORPUS_V1_CASES.length);

    const devClusters = new Set(getPiiCorpusSplit('dev').map((entry) => entry.clusterId));
    const heldClusters = new Set(getPiiCorpusSplit('held_out').map((entry) => entry.clusterId));
    for (const cluster of heldClusters) {
      expect(devClusters.has(cluster)).toBe(false);
    }

    const report = runPiiBenchmark();
    expect(report.splitClusterOverlapCount).toBe(0);
    expect(report.heldOut.datasetHashSha256).toBe(PII_CORPUS_V1_HELD_OUT_SHA256);
    expect(report.heldOut.falseFastPathCount).toBe(0);
    expect(report.dev.falseFastPathCount).toBe(0);
  });
});
