import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { DECISION_LATTICE_ORDER, type DecisionLevel } from '@vajra/shared-types';
import {
  applyMonotonicRecommendations,
  decisionRank,
  isAtLeastAsRestrictive,
  maxRestriction,
} from '@vajra/warden';

const decisionArb: fc.Arbitrary<DecisionLevel> = fc.constantFrom(...DECISION_LATTICE_ORDER);

describe('@vajra/warden lattice properties', () => {
  it('never produces a decision less restrictive than baseDecision or any recommendation', async () => {
    await fc.assert(
      fc.property(decisionArb, fc.array(decisionArb, { maxLength: 16 }), (base, recs) => {
        const resolved = maxRestriction(base, recs);
        expect(isAtLeastAsRestrictive(resolved, base)).toBe(true);
        for (const rec of recs) {
          expect(isAtLeastAsRestrictive(resolved, rec)).toBe(true);
        }
      }),
    );
  });

  it('is commutative, associative, and idempotent as a pairwise join', async () => {
    await fc.assert(
      fc.property(decisionArb, decisionArb, decisionArb, (a, b, c) => {
        expect(maxRestriction(a, [a])).toBe(a);
        expect(maxRestriction(a, [b])).toBe(maxRestriction(b, [a]));
        expect(maxRestriction(maxRestriction(a, [b]), [c])).toBe(
          maxRestriction(a, [maxRestriction(b, [c])]),
        );
      }),
    );
  });

  it('always stays strictly monotonic even when arbitrary invalid values are injected', async () => {
    await fc.assert(
      fc.property(
        decisionArb,
        fc.array(fc.anything(), { minLength: 1, maxLength: 8 }),
        (base, unknownRecs) => {
          const result = applyMonotonicRecommendations(base, unknownRecs);
          expect(decisionRank(result.decision)).toBeGreaterThanOrEqual(decisionRank(base));
          const hasInvalid = unknownRecs.some(
            (item) =>
              typeof item !== 'string' || !DECISION_LATTICE_ORDER.includes(item as DecisionLevel),
          );
          if (hasInvalid) {
            expect(result.decision).toBe('BLOCK');
            expect(result.failedClosed).toBe(true);
          }
        },
      ),
    );
  });
});
