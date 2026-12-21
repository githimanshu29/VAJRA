import * as fc from 'fast-check';
import request from 'supertest';
import { beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import {
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import type { SentinelRepository } from '@vajra/database';
import { apiErrorResponseSchema } from '@vajra/shared-types';
import { createRecordingMockProvider } from '@vajra/testkit';

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const APP_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_ID = 'aaaa1111-1111-4111-8111-111111111111';

describe('Sentinel API validation fuzzing (fast-check)', () => {
  const key = generateApiKey();
  let keyHash: string;

  beforeAll(async () => {
    keyHash = await hashApiKeySecret(key.keySecret);
  });

  function buildFuzzApp() {
    const mockProvider = createRecordingMockProvider();
    const authRepo: ApiKeyLookupRepository = {
      findByPrefix(prefix) {
        if (prefix !== key.keyPrefix) {
          return Promise.resolve(null);
        }
        const record: ApiKeyLookupRecord = {
          apiKeyId: KEY_ID,
          tenantId: TENANT_ID,
          applicationId: APP_ID,
          keyHash,
          scopes: ['chat:complete', 'requests:read', 'decisions:read', 'audit:read'],
          allowedPurposes: ['phase0_eval_allowed'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        };
        return Promise.resolve(record);
      },
    };
    const sentinelRepo: SentinelRepository = {
      beginChatRequest: () =>
        Promise.resolve({
          created: true as const,
          requestId: '11111111-1111-4111-8111-999999999999',
        }),
      recordDecision: () => Promise.resolve(),
      finalizeRequestOutcome: () => Promise.resolve(),
      reapStuckRequests: () => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] }),
      getRequestById: () => Promise.resolve(null),
      getDecisionById: () => Promise.resolve(null),
      listAuditEvents: () => Promise.resolve({ items: [], nextCursor: null, limit: 25 }),
    };
    const app = createApp({
      logger: createLogger({ level: 'silent', service: 'fuzz-test' }),
      provider: mockProvider,
      auth: { repository: authRepo },
      repository: sentinelRepo,
      rateLimitMaxRequests: 10_000,
    });
    return { app, mockProvider };
  }

  it('rejects arbitrary injected/malformed JSON objects without 500s, provider calls, or canary echoes', async () => {
    const { app, mockProvider } = buildFuzzApp();
    const canary = 'FUZZ_CANARY_DO_NOT_REFLECT_888';

    await fc.assert(
      fc.property(
        fc.record({
          extraKey: fc.string({ minLength: 1, maxLength: 20 }),
          stream: fc.constantFrom(true, 'yes', 1),
          temperature: fc.oneof(
            fc.double({ min: -100, max: -0.01, noNaN: true }),
            fc.double({ min: 2.01, max: 100, noNaN: true }),
          ),
          injectedTenant: fc.string({ minLength: 1, maxLength: 20 }),
        }),
        async (sample) => {
          const payload = {
            model: 'synthetic-model-v1',
            messages: [{ role: 'user', content: canary }],
            stream: sample.stream,
            temperature: sample.temperature,
            tenantId: sample.injectedTenant,
            [sample.extraKey]: canary,
          };

          const res = await request(app)
            .post('/v1/chat/completions')
            .set('authorization', `Bearer ${key.plaintextKey}`)
            .send(payload);

          expect(res.status).toBe(400);
          expect(apiErrorResponseSchema.safeParse(res.body).success).toBe(true);
          expect(JSON.stringify(res.body)).not.toContain(canary);
          expect(mockProvider.getCallCount()).toBe(0);
        },
      ),
      { numRuns: 20 },
    );
  });

  it('rejects arbitrary invalid UUID path params and invalid Idempotency-Key headers cleanly', async () => {
    const { app, mockProvider } = buildFuzzApp();

    await fc.assert(
      fc.property(
        fc.stringMatching(/^[a-z0-9-]{1,20}$/).filter((value) => value.length < 36),
        async (badId) => {
          const reqRes = await request(app)
            .get(`/v1/requests/${badId}`)
            .set('authorization', `Bearer ${key.plaintextKey}`);
          expect(reqRes.status).toBe(400);
          expect(apiErrorResponseSchema.safeParse(reqRes.body).success).toBe(true);

          const decRes = await request(app)
            .get(`/v1/decisions/${badId}`)
            .set('authorization', `Bearer ${key.plaintextKey}`);
          expect(decRes.status).toBe(400);
          expect(apiErrorResponseSchema.safeParse(decRes.body).success).toBe(true);
        },
      ),
      { numRuns: 15 },
    );

    await fc.assert(
      fc.property(
        fc.stringMatching(/^[A-Za-z0-9]{1,8} [A-Za-z0-9]{1,8}$/),
        async (badIdempotencyKey) => {
          const res = await request(app)
            .post('/v1/chat/completions')
            .set('authorization', `Bearer ${key.plaintextKey}`)
            .set('idempotency-key', badIdempotencyKey)
            .send({
              model: 'synthetic-model-v1',
              messages: [{ role: 'user', content: 'Hello' }],
            });
          expect(res.status).toBe(400);
          expect(apiErrorResponseSchema.safeParse(res.body).success).toBe(true);
          expect(mockProvider.getCallCount()).toBe(0);
        },
      ),
      { numRuns: 10 },
    );
  });
});
