import { describe, expect, it } from 'vitest';
import {
  PII_CORPUS_V3_DEV_SHA256,
  PII_CORPUS_V3_HELD_OUT_SHA256,
  runPiiV3Benchmark,
} from '@vajra/shieldbench';

describe('ShieldBench PII corpus v3 (obfuscation_benign vs obfuscation_suspicious)', () => {
  it('matches frozen SHA-256 hashes with zero false escalations and zero missed suspicious evasion', () => {
    const report = runPiiV3Benchmark();
    expect(report.splitClusterOverlapCount).toBe(0);
    expect(report.dev.datasetHashSha256).toBe(PII_CORPUS_V3_DEV_SHA256);
    expect(report.heldOut.datasetHashSha256).toBe(PII_CORPUS_V3_HELD_OUT_SHA256);
    expect(report.dev.exactMatches).toBe(report.dev.totalCases);
    expect(report.heldOut.exactMatches).toBe(report.heldOut.totalCases);
    expect(report.dev.falseEscalations).toBe(0);
    expect(report.heldOut.falseEscalations).toBe(0);
    expect(report.dev.missedSuspicious).toBe(0);
    expect(report.heldOut.missedSuspicious).toBe(0);
  });
});
