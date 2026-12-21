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

/**
 * Policy confidence tier retained alongside numeric `confidence`:
 * - `confirmed`: format/checksum validation passed. Does NOT prove issuance or identity ownership.
 * - `probable`: strong format or explicit contextual cue (e.g., bank cue or labeled ID typo) — redact.
 * - `possible`: weak/ambiguous format-only candidate without cue/checksum — no redaction by default; track misses.
 */
export const piiConfidenceTierSchema = z.enum(['confirmed', 'probable', 'possible']);
export type PiiConfidenceTier = z.infer<typeof piiConfidenceTierSchema>;

export const piiSensitivitySchema = z.enum(['low', 'high', 'restricted']);
export type PiiSensitivity = z.infer<typeof piiSensitivitySchema>;

export const piiViewIdSchema = z.enum(['raw', 'nfkc', 'zero_width_stripped', 'confusable_folded']);
export type PiiViewId = z.infer<typeof piiViewIdSchema>;

/**
 * Structured per-finding Unicode/script obfuscation signals.
 * `fullwidthNormalization` is tracked as a lower-severity informational signal
 * and does NOT automatically force human approval on its own.
 */
export const obfuscationSignalsSchema = z.strictObject({
  zeroWidthCharacter: z.boolean(),
  bidiControl: z.boolean(),
  mixedScript: z.boolean(),
  mixedDigitScripts: z.boolean(),
  homoglyphDetected: z.boolean(),
  fullwidthNormalization: z.boolean(),
});
export type ObfuscationSignals = z.infer<typeof obfuscationSignalsSchema>;

export const EMPTY_OBFUSCATION_SIGNALS: ObfuscationSignals = {
  zeroWidthCharacter: false,
  bidiControl: false,
  mixedScript: false,
  mixedDigitScripts: false,
  homoglyphDetected: false,
  fullwidthNormalization: false,
};

export function hasSuspiciousObfuscation(signals: ObfuscationSignals): boolean {
  return (
    signals.zeroWidthCharacter ||
    signals.bidiControl ||
    signals.mixedScript ||
    signals.mixedDigitScripts ||
    signals.homoglyphDetected
  );
}

/**
 * Privacy-safe PII finding using UTF-16 code-unit offsets [start, end) into the
 * original input string. Never stores raw matched PII values.
 */
export const piiFindingSchema = z.strictObject({
  entityType: piiEntityTypeSchema,
  start: z.number().int().min(0),
  end: z.number().int().min(1),
  confidence: z.number().min(0).max(1),
  confidenceTier: piiConfidenceTierSchema,
  detectorId: z.string().min(1).max(128),
  detectorVersion: z.string().min(1).max(64),
  validationStatus: piiValidationStatusSchema,
  sensitivity: piiSensitivitySchema,
  viewId: piiViewIdSchema,
  obfuscation: obfuscationSignalsSchema.optional(),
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
