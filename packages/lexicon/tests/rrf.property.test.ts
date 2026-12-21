import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { computeRrfScores } from '@vajra/lexicon';

describe('@vajra/lexicon RRF property tests', () => {
  it('produces non-increasing, positive, duplicate-free fused rankings bounded by topK', async () => {
    await fc.assert(
      fc.property(
        fc.array(fc.string({ minLength: 1, maxLength: 8 }), { maxLength: 25 }),
        fc.array(fc.string({ minLength: 1, maxLength: 8 }), { maxLength: 25 }),
        fc.integer({ min: 1, max: 100 }),
        fc.integer({ min: 1, max: 15 }),
        (sparse, dense, rrfK, topK) => {
          const fused = computeRrfScores(sparse, dense, { rrfK, topK });
          expect(fused.length).toBeLessThanOrEqual(topK);

          const seen = new Set<string>();
          for (let i = 0; i < fused.length; i += 1) {
            const cur = fused[i];
            if (cur === undefined) continue;
            expect(seen.has(cur.chunkId)).toBe(false);
            seen.add(cur.chunkId);
            expect(cur.score).toBeGreaterThan(0);
            if (i > 0) {
              const prev = fused[i - 1];
              if (prev !== undefined) {
                expect(prev.score).toBeGreaterThanOrEqual(cur.score - 1e-12);
              }
            }
          }
        },
      ),
      { numRuns: 100 },
    );
  });
});
