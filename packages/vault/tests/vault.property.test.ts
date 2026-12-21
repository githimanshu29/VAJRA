import crypto from 'node:crypto';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { PiiFinding } from '@vajra/shared-types';
import {
  createLocalEnvKms,
  decryptEnvelope,
  encryptEnvelope,
  redactText,
  VaultCryptoError,
} from '@vajra/vault';

describe('@vajra/vault property tests', () => {
  it('modifies only the selected [start, end) spans and leaves all untouched text identical', async () => {
    await fc.assert(
      fc.property(
        fc.string({ maxLength: 20 }),
        fc.string({ minLength: 1, maxLength: 12 }),
        fc.string({ maxLength: 20 }),
        fc.string({ minLength: 1, maxLength: 12 }),
        fc.string({ maxLength: 20 }),
        fc.constantFrom('mask' as const, 'tokenize' as const),
        (prefix, span1, middle, span2, suffix, mode) => {
          const original = `${prefix}${span1}${middle}${span2}${suffix}`;
          const f1Start = prefix.length;
          const f1End = f1Start + span1.length;
          const f2Start = f1End + middle.length;
          const f2End = f2Start + span2.length;

          const findings: PiiFinding[] = [
            {
              entityType: 'IN_PAN',
              start: f1Start,
              end: f1End,
              confidence: 0.95,
              confidenceTier: 'confirmed',
              detectorId: 'prop',
              detectorVersion: '0.2.0',
              validationStatus: 'valid',
              sensitivity: 'high',
              viewId: 'raw',
            },
            {
              entityType: 'EMAIL',
              start: f2Start,
              end: f2End,
              confidence: 0.95,
              confidenceTier: 'confirmed',
              detectorId: 'prop',
              detectorVersion: '0.2.0',
              validationStatus: 'valid',
              sensitivity: 'high',
              viewId: 'raw',
            },
          ];

          const result = redactText(original, findings, mode);
          const rep1 = result.records[0]?.replacement ?? '';
          const rep2 = result.records[1]?.replacement ?? '';
          expect(result.redactedText).toBe(`${prefix}${rep1}${middle}${rep2}${suffix}`);
        },
      ),
    );
  });

  it('round-trips arbitrary Unicode strings through AES-256-GCM envelope encryption and rejects wrong tenantId', async () => {
    const kms = createLocalEnvKms({
      activeKeyId: 'prop-k1',
      keys: { 'prop-k1': crypto.randomBytes(32) },
    });
    const aadA = {
      tenantId: '11111111-1111-4111-8111-111111111111',
      requestId: 'req-prop',
      purpose: 'vault_token:IN_PAN',
    };
    const aadB = {
      ...aadA,
      tenantId: '22222222-2222-4222-8222-222222222222',
    };

    await fc.assert(
      fc.property(fc.string({ maxLength: 100 }), async (secretText) => {
        const envelope = await encryptEnvelope(secretText, kms, aadA);
        expect(await decryptEnvelope(envelope, kms, aadA)).toBe(secretText);
        await expect(decryptEnvelope(envelope, kms, aadB)).rejects.toBeInstanceOf(VaultCryptoError);
      }),
      { numRuns: 30 },
    );
  });
});
