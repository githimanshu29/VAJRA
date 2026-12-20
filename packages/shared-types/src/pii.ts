import { z } from 'zod';

export const piiEntityTypeSchema = z.enum([
  'IN_PAN',
  'IN_AADHAAR',
  'IN_PHONE',
  'EMAIL',
  'IN_UPI',
  'IN_IFSC',
  'IN_BANK_ACCOUNT',
  'IN_GSTIN',
]);
export type PiiEntityType = z.infer<typeof piiEntityTypeSchema>;

export const piiValidationStatusSchema = z.enum(['valid', 'invalid', 'unknown']);
export type PiiValidationStatus = z.infer<typeof piiValidationStatusSchema>;

export const piiSensitivitySchema = z.enum(['low', 'high', 'restricted']);
export type PiiSensitivity = z.infer<typeof piiSensitivitySchema>;

export const piiViewIdSchema = z.enum(['raw', 'nfkc', 'zero_width_stripped', 'confusable_folded']);
export type PiiViewId = z.infer<typeof piiViewIdSchema>;

/**
 * Privacy-safe PII finding using UTF-16 code-unit offsets [start, end) into the
 * original input string. Never stores raw matched PII values.
 */
export const piiFindingSchema = z.strictObject({
  entityType: piiEntityTypeSchema,
  start: z.number().int().min(0),
  end: z.number().int().min(1),
  confidence: z.number().min(0).max(1),
  detectorId: z.string().min(1).max(128),
  detectorVersion: z.string().min(1).max(64),
  validationStatus: piiValidationStatusSchema,
  sensitivity: piiSensitivitySchema,
  viewId: piiViewIdSchema,
});
export type PiiFinding = z.infer<typeof piiFindingSchema>;

export const piiInspectionResultSchema = z.strictObject({
  engineVersion: z.string().min(1),
  originalLength: z.number().int().min(0),
  findings: z.array(piiFindingSchema),
  /** True when obfuscation views differed from raw text (useful uncertainty signal for routing). */
  obfuscationDetected: z.boolean(),
});
export type PiiInspectionResult = z.infer<typeof piiInspectionResultSchema>;
