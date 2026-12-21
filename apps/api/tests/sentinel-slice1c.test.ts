import crypto from 'node:crypto';
import request from 'supertest';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createApp } from '@vajra/api';
import {
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import { createInMemoryProviderPolicyRepository, type SentinelRepository } from '@vajra/database';
import {
  buildAllowedChatRequest,
  buildBlockedByMarkerChatRequest,
  buildReviewRequiredChatRequest,
  createRecordingMockProvider,
} from '@vajra/testkit';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_A_ID = 'aaaa1111-1111-4111-8111-111111111111';

describe('Sentinel Slice 1C middleware and route guards', () => {
  const logger = createLogger({ level: 'silent', service: 'slice1c-test' });
  const keyFull = generateApiKey();
  const keyReadOnly = generateApiKey();
  const keyRevoked = generateApiKey();
  let hashFull: string;
  let hashReadOnly: string;
  let hashRevoked: string;

  beforeAll(async () => {
    [hashFull, hashReadOnly, hashRevoked] = await Promise.all([
      hashApiKeySecret(keyFull.keySecret),
      hashApiKeySecret(keyReadOnly.keySecret),
      hashApiKeySecret(keyRevoked.keySecret),
    ]);
  });

  function makeAuthRepo(): ApiKeyLookupRepository {
    const map = new Map<string, ApiKeyLookupRecord>([
      [
        keyFull.keyPrefix,
        {
          apiKeyId: KEY_A_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hashFull,
          scopes: ['chat:complete', 'requests:read', 'decisions:read', 'audit:read'],
          allowedPurposes: [
            'phase0_eval_allowed',
            'phase0_eval_blocked_marker',
            'phase0_eval_blocked_tag',
            'phase0_eval_review',
          ],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        keyReadOnly.keyPrefix,
        {
          apiKeyId: 'aaaa2222-2222-4222-8222-222222222222',
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hashReadOnly,
          scopes: ['requests:read'],
          allowedPurposes: [],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        keyRevoked.keyPrefix,
        {
          apiKeyId: 'aaaa3333-3333-4333-8333-333333333333',
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hashRevoked,
          scopes: ['chat:complete'],
          allowedPurposes: [],
          keyStatus: 'revoked',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
    ]);

    return {
      findByPrefix(prefix) {
        return Promise.resolve(map.get(prefix) ?? null);
      },
    };
  }

  function makePolicyRepo(allowedProviders: string[] = ['recording-mock-provider', 'slow-mock']) {
    return createInMemoryProviderPolicyRepository([
      {
        tenantId: TENANT_A,
        applicationId: APP_A,
        allowedProviders,
        allowedFallbackProviders: [],
        policyVersion: 'v1',
        enabled: true,
      },
    ]);
  }

  it('rejects unsafe allowUnauthenticatedForTests environments (VAJRA_ENV and NODE_ENV guard)', () => {
    const prevNode = process.env['NODE_ENV'];
    const prevVajra = process.env['VAJRA_ENV'];
    process.env['NODE_ENV'] = 'production';
    process.env['VAJRA_ENV'] = 'production';
    try {
      expect(() => createApp({ logger, allowUnauthenticatedForTests: true })).toThrow(/forbidden/i);
      expect(() =>
        createApp({
          logger,
          allowUnauthenticatedForTests: true,
          vajraEnv: 'test',
          nodeEnv: 'development',
        }),
      ).toThrow(/forbidden/i);
      expect(() =>
        createApp({
          logger,
          allowUnauthenticatedForTests: true,
          vajraEnv: undefined,
          nodeEnv: 'test',
        }),
      ).toThrow(/forbidden|missing|invalid/i);
    } finally {
      process.env['NODE_ENV'] = prevNode;
      process.env['VAJRA_ENV'] = prevVajra;
    }
  });

  it('fails closed with 401 when auth is neither configured nor test-bypassed', async () => {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider });
    const res = await request(app).post('/v1/chat/completions').send(buildAllowedChatRequest());
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_api_key');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('returns identical generic 401 for missing, unknown, bad-secret, revoked, and conflicting keys', async () => {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      auth: { repository: makeAuthRepo() },
    });

    const missing = await request(app).post('/v1/chat/completions').send(buildAllowedChatRequest());
    const badSecret = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer vajra_${keyFull.keyPrefix}_${generateApiKey().keySecret}`)
      .send(buildAllowedChatRequest());
    const revoked = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyRevoked.plaintextKey}`)
      .send(buildAllowedChatRequest());
    const conflicting = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .set('x-api-key', keyRevoked.plaintextKey)
      .send(buildAllowedChatRequest());

    for (const res of [missing, badSecret, revoked, conflicting]) {
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('invalid_api_key');
      expect(res.body.error.message).toBe('Valid API key credentials are required.');
    }
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('enforces per-endpoint scopes with 403 insufficient_scope', async () => {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      auth: { repository: makeAuthRepo() },
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyReadOnly.plaintextKey}`)
      .send(buildAllowedChatRequest());

    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('insufficient_scope');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('returns 429 when rate limit is exceeded while keeping /health/live unthrottled', async () => {
    const app = createApp({
      logger,
      auth: { repository: makeAuthRepo() },
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 2,
    });

    const r1 = await request(app).get('/v1/audit-events');
    const r2 = await request(app).get('/v1/audit-events');
    const r3 = await request(app).get('/v1/audit-events');
    const health = await request(app).get('/health/live');

    expect(r1.status).toBe(401);
    expect(r2.status).toBe(401);
    expect(r3.status).toBe(429);
    expect(r3.body.error.code).toBe('rate_limit_exceeded');
    expect(health.status).toBe(200);
  });

  it('validates Idempotency-Key and fails closed before provider egress when decision persistence fails', async () => {
    const mockProvider = createRecordingMockProvider();
    const failingRepo: SentinelRepository = {
      beginChatRequest: vi.fn(() =>
        Promise.resolve({ created: true as const, requestId: crypto.randomUUID() }),
      ),
      recordDecision: vi.fn(() => Promise.reject(new Error('db_write_failed'))),
      finalizeRequestOutcome: vi.fn(() => Promise.resolve()),
      reapStuckRequests: vi.fn(() => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] })),
      getRequestById: vi.fn(() => Promise.resolve(null)),
      getDecisionById: vi.fn(() => Promise.resolve(null)),
      listAuditEvents: vi.fn(() => Promise.resolve({ items: [], nextCursor: null, limit: 25 })),
    };

    const app = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: makePolicyRepo(),
      auth: { repository: makeAuthRepo() },
      repository: failingRepo,
    });

    const badKey = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .set('idempotency-key', 'bad key with spaces')
      .send(buildAllowedChatRequest());
    expect(badKey.status).toBe(400);
    expect(badKey.body.error.code).toBe('invalid_idempotency_key');

    const failPersist = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest());
    expect(failPersist.status).toBe(503);
    expect(failPersist.body.error.code).toBe('persistence_unavailable');

    const failBlockPersist = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildBlockedByMarkerChatRequest());
    expect(failBlockPersist.status).toBe(503);
    expect(failBlockPersist.body.error.code).toBe('persistence_unavailable');

    const failReviewPersist = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildReviewRequiredChatRequest());
    expect(failReviewPersist.status).toBe(503);
    expect(failReviewPersist.body.error.code).toBe('persistence_unavailable');

    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('enforces post-auth API-key quota independently of pre-auth IP limits', async () => {
    const app = createApp({
      logger,
      provider: createRecordingMockProvider(),
      providerPolicies: makePolicyRepo(),
      auth: { repository: makeAuthRepo() },
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 100,
      rateLimitTenantMaxRequests: 100,
      rateLimitApiKeyMaxRequests: 1,
    });

    const first = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest());
    const second = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest());

    expect(first.status).toBe(200);
    expect(second.status).toBe(429);
    expect(second.body.error.code).toBe('api_key_rate_limit_exceeded');
  });

  it('validates UUID path params and rejects invalid audit pagination cursors', async () => {
    const repo: SentinelRepository = {
      beginChatRequest: vi.fn(() =>
        Promise.resolve({ created: true as const, requestId: crypto.randomUUID() }),
      ),
      recordDecision: vi.fn(() => Promise.resolve()),
      finalizeRequestOutcome: vi.fn(() => Promise.resolve()),
      reapStuckRequests: vi.fn(() => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] })),
      getRequestById: vi.fn(() => Promise.resolve(null)),
      getDecisionById: vi.fn(() => Promise.resolve(null)),
      listAuditEvents: vi.fn(() => Promise.resolve({ items: [], nextCursor: null, limit: 25 })),
    };

    const app = createApp({
      logger,
      auth: { repository: makeAuthRepo() },
      repository: repo,
    });

    const badReqId = await request(app)
      .get('/v1/requests/not-a-uuid')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`);
    expect(badReqId.status).toBe(400);
    expect(badReqId.body.error.code).toBe('invalid_request_id');

    const badDecId = await request(app)
      .get('/v1/decisions/not-a-uuid')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`);
    expect(badDecId.status).toBe(400);
    expect(badDecId.body.error.code).toBe('invalid_decision_id');

    const badLimit = await request(app)
      .get('/v1/audit-events?limit=500')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`);
    expect(badLimit.status).toBe(400);
    expect(badLimit.body.error.code).toBe('invalid_query');
  });

  it('caps in-flight concurrency with 503 and releases slot after completion', async () => {
    let releaseProvider: () => void = () => undefined;
    const providerGate = new Promise<void>((resolve) => {
      releaseProvider = resolve;
    });
    const slowProvider = {
      providerId: 'slow-mock',
      async complete() {
        await providerGate;
        return {
          id: 'slow-1',
          object: 'chat.completion' as const,
          created: 1,
          model: 'synthetic-eval-model-v1',
          choices: [
            {
              index: 0,
              message: { role: 'assistant' as const, content: 'ok' },
              finish_reason: 'stop' as const,
            },
          ],
          usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
        };
      },
    };

    const app = createApp({
      logger,
      provider: slowProvider,
      providerPolicies: makePolicyRepo(),
      auth: { repository: makeAuthRepo() },
      maxConcurrentRequests: 1,
    });

    const firstPromise = request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest())
      .then((res) => res);

    // Yield briefly so first request enters the slow provider.
    await new Promise((resolve) => setTimeout(resolve, 60));

    const secondRes = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest());
    expect(secondRes.status).toBe(503);
    expect(secondRes.body.error.code).toBe('server_overloaded');

    releaseProvider();
    const firstRes = await firstPromise;
    expect(firstRes.status).toBe(200);

    // Slot must be released once first finishes.
    const thirdRes = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest());
    expect(thirdRes.status).toBe(200);
  });

  it('derives keyed pseudonymous dataPrincipalRef, fails closed without secret, and never forwards raw value', async () => {
    const rawPrincipal = 'raw-customer-email@example.test';
    const mockProvider = createRecordingMockProvider();
    const beginChatRequest = vi.fn((_input: { readonly dataPrincipalRef?: string | undefined }) =>
      Promise.resolve({ created: true as const, requestId: crypto.randomUUID() }),
    );
    const repo: SentinelRepository = {
      beginChatRequest,
      recordDecision: vi.fn(() => Promise.resolve()),
      finalizeRequestOutcome: vi.fn(() => Promise.resolve()),
      reapStuckRequests: vi.fn(() => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] })),
      getRequestById: vi.fn(() => Promise.resolve(null)),
      getDecisionById: vi.fn(() => Promise.resolve(null)),
      listAuditEvents: vi.fn(() => Promise.resolve({ items: [], nextCursor: null, limit: 25 })),
    };

    // Short secret (<32 bytes) rejected fail-closed at startup.
    expect(() =>
      createApp({
        logger,
        provider: mockProvider,
        auth: { repository: makeAuthRepo() },
        repository: repo,
        principalRefSecret: Buffer.from('too-short'),
      }),
    ).toThrow(/32 bytes/);

    // Missing secret fails closed with 503 when caller supplies dataPrincipalRef.
    const unconfiguredApp = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: makePolicyRepo(),
      auth: { repository: makeAuthRepo() },
      repository: repo,
    });
    const unconfiguredRes = await request(unconfiguredApp)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Hello cleanly' }],
        metadata: { dataPrincipalRef: rawPrincipal },
      });
    expect(unconfiguredRes.status).toBe(503);
    expect(unconfiguredRes.body.error.code).toBe('principal_ref_unavailable');
    expect(beginChatRequest).not.toHaveBeenCalled();
    expect(mockProvider.getCallCount()).toBe(0);

    // Configured secret derives dp_v1_<64hex> pseudonym and strips raw metadata before egress.
    const secret = crypto.randomBytes(32);
    const configuredApp = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: makePolicyRepo(),
      auth: { repository: makeAuthRepo() },
      repository: repo,
      principalRefSecret: secret,
    });
    const okRes = await request(configuredApp)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Hello cleanly' }],
        metadata: { dataPrincipalRef: rawPrincipal },
      });
    expect(okRes.status).toBe(200);
    expect(beginChatRequest).toHaveBeenCalledTimes(1);
    const persistedRef = beginChatRequest.mock.calls[0]?.[0]?.dataPrincipalRef;
    expect(persistedRef).toMatch(/^dp_v1_[a-f0-9]{64}$/);
    expect(persistedRef).not.toContain(rawPrincipal);
    expect(JSON.stringify(mockProvider.getCalls()[0]?.payload)).not.toContain(rawPrincipal);
    expect(JSON.stringify(mockProvider.getCalls()[0]?.payload)).not.toContain('dataPrincipalRef');
  });

  it('enforces registered application purposes fail-closed without echoing raw purpose or calling provider', async () => {
    const mockProvider = createRecordingMockProvider();
    const beginChatRequest = vi.fn(() =>
      Promise.resolve({ created: true as const, requestId: crypto.randomUUID() }),
    );
    const repo: SentinelRepository = {
      beginChatRequest,
      recordDecision: vi.fn(() => Promise.resolve()),
      finalizeRequestOutcome: vi.fn(() => Promise.resolve()),
      reapStuckRequests: vi.fn(() => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] })),
      getRequestById: vi.fn(() => Promise.resolve(null)),
      getDecisionById: vi.fn(() => Promise.resolve(null)),
      listAuditEvents: vi.fn(() => Promise.resolve({ items: [], nextCursor: null, limit: 25 })),
    };

    const app = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: makePolicyRepo(),
      auth: { repository: makeAuthRepo() },
      repository: repo,
    });

    // Unregistered purpose (including canary string) is rejected 403 with 0 DB writes and 0 provider calls.
    const rawBadPurpose = 'UNREGISTERED_PURPOSE_CANARY_9876543210';
    const rejected = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Hello cleanly' }],
        metadata: { purpose: rawBadPurpose },
      });
    expect(rejected.status).toBe(403);
    expect(rejected.body.error.code).toBe('unregistered_purpose');
    expect(rejected.body.error.type).toBe('authorization_error');
    expect(JSON.stringify(rejected.body)).not.toContain(rawBadPurpose);
    expect(beginChatRequest).not.toHaveBeenCalled();
    expect(mockProvider.getCallCount()).toBe(0);

    // Wildcard '*' does NOT bypass exact-match check when purpose is unregistered.
    const wildcardAttempt = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Hello cleanly' }],
        metadata: { purpose: '*' },
      });
    expect(wildcardAttempt.status).toBe(403);
    expect(wildcardAttempt.body.error.code).toBe('unregistered_purpose');
    expect(beginChatRequest).not.toHaveBeenCalled();

    // Empty allowedPurposes list fails closed for any supplied purpose.
    const emptyPurposesRepo: ApiKeyLookupRepository = {
      findByPrefix(prefix) {
        if (prefix !== keyFull.keyPrefix) {
          return Promise.resolve(null);
        }
        return Promise.resolve({
          apiKeyId: KEY_A_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hashFull,
          scopes: ['chat:complete'],
          allowedPurposes: [],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        } as ApiKeyLookupRecord);
      },
    };
    const emptyPurposesApp = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: makePolicyRepo(),
      auth: { repository: emptyPurposesRepo },
      repository: repo,
    });
    const emptyDenied = await request(emptyPurposesApp)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest('Hello cleanly'));
    expect(emptyDenied.status).toBe(403);
    expect(emptyDenied.body.error.code).toBe('unregistered_purpose');
    expect(beginChatRequest).not.toHaveBeenCalled();
    expect(mockProvider.getCallCount()).toBe(0);

    // Omitting metadata.purpose remains allowed (persists purpose: null).
    const omittedAllowed = await request(emptyPurposesApp)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Hello cleanly' }],
      });
    expect(omittedAllowed.status).toBe(200);
    expect(beginChatRequest).toHaveBeenCalledTimes(1);
    expect(mockProvider.getCallCount()).toBe(1);

    // Registered purpose succeeds and is stripped before provider egress.
    const allowed = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send(buildAllowedChatRequest('Hello cleanly'));
    expect(allowed.status).toBe(200);
    expect(beginChatRequest).toHaveBeenCalledTimes(2);
    expect(mockProvider.getCallCount()).toBe(2);
    expect(JSON.stringify(mockProvider.getCalls()[1]?.payload)).not.toContain(
      'phase0_eval_allowed',
    );
  });
});
