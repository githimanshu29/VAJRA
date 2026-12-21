import { describe, expect, it } from 'vitest';
import {
  getPiiCorpusV2Split,
  PII_CORPUS_V2_CASES,
  PII_CORPUS_V2_HELD_OUT_SHA256,
  runPiiV2Benchmark,
} from '@vajra/shieldbench';

describe('ShieldBench PII corpus v2 (frozen held-out integrity)', () => {
  it('keeps disjoint clusters and matches the pre-fix frozen held-out SHA-256', () => {
    const ids = new Set(PII_CORPUS_V2_CASES.map((entry) => entry.id));
    expect(ids.size).toBe(PII_CORPUS_V2_CASES.length);

    const devClusters = new Set(getPiiCorpusV2Split('dev').map((entry) => entry.clusterId));
    const heldClusters = new Set(getPiiCorpusV2Split('held_out').map((entry) => entry.clusterId));
    for (const cluster of heldClusters) {
      expect(devClusters.has(cluster)).toBe(false);
    }

    const report = runPiiV2Benchmark();
    expect(report.splitClusterOverlapCount).toBe(0);
    expect(report.heldOut.datasetHashSha256).toBe(PII_CORPUS_V2_HELD_OUT_SHA256);
    expect(report.dev.falseEscalations).toBe(0);
    expect(report.heldOut.falseEscalations).toBe(0);
  });
});
