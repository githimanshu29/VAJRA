import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  computeHmacSignature,
  createInMemoryNonceStore,
  generateApiKey,
  parseApiKey,
  verifyHmacRequest,
} from '@vajra/auth';

describe('@vajra/auth property tests', () => {
  it('always round-trips generated API keys through parseApiKey', async () => {
    await fc.assert(
      fc.property(fc.integer({ min: 0, max: 100 }), () => {
        const key = generateApiKey();
        expect(parseApiKey(key.plaintextKey)).toEqual({
          keyPrefix: key.keyPrefix,
          keySecret: key.keySecret,
        });
      }),
    );
  });

  it('rejects arbitrary body mutations for HMAC-SHA256 verification', async () => {
    const nowSec = 1_766_265_600;
    await fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 64 }),
        fc.string({ minLength: 1, maxLength: 64 }),
        async (originalBody, candidateBody) => {
          fc.pre(originalBody !== candidateBody);
          const nonceStore = createInMemoryNonceStore({ nowMs: () => nowSec * 1000 });
          const sig = computeHmacSignature('synthetic_secret', {
            method: 'POST',
            path: '/v1/chat/completions',
            timestampSec: String(nowSec),
            nonce: 'nonce_property_123456',
            rawBody: originalBody,
          });
          const res = await verifyHmacRequest({
            scopeKey: 'tenant-prop',
            signingSecret: 'synthetic_secret',
            method: 'POST',
            path: '/v1/chat/completions',
            timestampSec: String(nowSec),
            nonce: 'nonce_property_123456',
            rawBody: candidateBody,
            providedSignature: sig,
            nonceStore,
            nowSec,
          });
          expect(res).toEqual({ ok: false, reason: 'invalid_signature' });
        },
      ),
    );
  });
});
