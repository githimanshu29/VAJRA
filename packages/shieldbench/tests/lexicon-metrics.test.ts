import { describe, expect, it } from 'vitest';
import { computePercentile, scoreRankedSlugs } from '@vajra/shieldbench';

describe('ShieldBench Lexicon retrieval metrics', () => {
  it('computes Recall@3, Recall@5, reciprocal rank, and nDCG@5 accurately with deduplicated slugs', () => {
    const perfect = scoreRankedSlugs(['a', 'a', 'b'], ['a', 'b']);
    expect(perfect.recallAt3).toBe(1);
    expect(perfect.recallAt5).toBe(1);
    expect(perfect.rr).toBe(1);
    expect(perfect.ndcgAt5).toBeCloseTo(1, 4);

    const lower = scoreRankedSlugs(['x', 'y', 'z', 'a'], ['a']);
    expect(lower.recallAt3).toBe(0);
    expect(lower.recallAt5).toBe(1);
    expect(lower.rr).toBe(0.25);
    expect(lower.ndcgAt5).toBeCloseTo(1 / Math.log2(5), 4);

    expect(computePercentile([1, 2, 3, 4, 5], 50)).toBe(3);
    expect(computePercentile([1, 2, 3, 4, 5], 95)).toBe(5);
  });
});
