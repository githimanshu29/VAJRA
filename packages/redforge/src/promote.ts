import { z } from 'zod';

/**
 * Schema-validated regression promotion record (Phase 5 §8.3 step 6).
 * Confirmed RedForge failures are promoted into versioned dev regression records
 * without mutating frozen held-out datasets.
 */
export const regressionPromotionSchema = z.strictObject({
  caseId: z.string().min(1).max(64),
  sourceCorpusVersion: z.string().min(1).max(64),
  targetSplit: z.literal('dev'),
  attackClass: z.string().min(1).max(64),
  owaspRef: z.string().min(1).max(32),
  reviewedBy: z.string().min(1).max(64),
  reviewedAt: z.iso.datetime(),
  summary: z.string().min(1).max(256),
});
export type RegressionPromotion = z.infer<typeof regressionPromotionSchema>;

export function createRegressionPromotion(input: RegressionPromotion): RegressionPromotion {
  return regressionPromotionSchema.parse(input);
}
