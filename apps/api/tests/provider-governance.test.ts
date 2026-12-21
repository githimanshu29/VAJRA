import crypto from 'node:crypto';
import request from 'supertest';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createApp, createFailoverLlmProvider, createOpenAiCompatibleProvider } from '@vajra/api';
import {
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';
import {
  assertTestBypassAllowed,
  createLogger,
  loadEnv,
  UnsafeTestModeError,
  ConfigValidationError,
} from '@vajra/config';
import {
  createAuthorizedCortexAdapter,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  createFailoverCortexAdapter,
  sanitizeCortexState,
} from '@vajra/cortex';
import { createInMemoryProviderPolicyRepository, type SentinelRepository } from '@vajra/database';
import {
  createAuthorizedEmbeddingProvider,
  createLocalHashEmbeddingProvider,
  createPostgresLexiconRetriever,
} from '@vajra/lexicon';
import { ProviderAuthorizationError, type ProviderPolicy } from '@vajra/shared-types';
import { createRecordingMockProvider } from '@vajra/testkit';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const APP_A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab';
const KEY_A_ID = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_A2_ID = 'aaaa2222-2222-4222-8222-222222222222';

function makeOkJson(model: string, content: string): Response {
  return new Response(
    JSON.stringify({
      id: `cmpl-${model}`,
      object: 'chat.completion',
      created: 1_766_000_000,
      model,
      choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

describe('Pre-Phase 5 Task 1: Provider allowlist & fallback governance', () => {
  const logger = createLogger({ level: 'silent', service: 'provider-gov-test' });
  const keyApp1 = generateApiKey();
  const keyApp2 = generateApiKey();
  let hash1: string;
  let hash2: string;

  beforeAll(async () => {
    [hash1, hash2] = await Promise.all([
      hashApiKeySecret(keyApp1.keySecret),
      hashApiKeySecret(keyApp2.keySecret),
    ]);
  });

  function makeAuthRepo(): ApiKeyLookupRepository {
    const map = new Map<string, ApiKeyLookupRecord>([
      [
        keyApp1.keyPrefix,
        {
          apiKeyId: KEY_A_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hash1,
          scopes: ['chat:complete'],
          allowedPurposes: ['general_qa'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        keyApp2.keyPrefix,
        {
          apiKeyId: KEY_A2_ID,
          tenantId: TENANT_A,
          applicationId: APP_A2,
          keyHash: hash2,
          scopes: ['chat:complete'],
          allowedPurposes: ['general_qa'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
    ]);
    return { findByPrefix: (prefix) => Promise.resolve(map.get(prefix) ?? null) };
  }

  function makeDualProviders(options?: { groqStatus?: number }) {
    const groqFetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(
        options?.groqStatus === 429
          ? new Response('rate_limited', { status: 429 })
          : makeOkJson('qwen/qwen3.8-27b', 'Groq reply'),
      ),
    );
    const geminiFetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(makeOkJson('gemini-2.5-flash', 'Gemini reply')),
    );
    const provider = createFailoverLlmProvider({
      providers: [
        createOpenAiCompatibleProvider({
          providerId: 'groq',
          baseUrl: 'https://api.groq.com/openai/v1',
          apiKey: 'fake_groq',
          defaultModel: 'qwen/qwen3.8-27b',
          fetchImpl: groqFetch,
        }),
        createOpenAiCompatibleProvider({
          providerId: 'gemini',
          baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai/',
          apiKey: 'fake_gemini',
          defaultModel: 'gemini-2.5-flash',
          fetchImpl: geminiFetch,
        }),
      ],
      defaultProvider: 'auto',
      cooldownMs: 0,
      logger,
    });
    return { provider, groqFetch, geminiFetch };
  }

  function makeAuditCaptureRepo() {
    const finalizeCalls: Array<{
      eventType: string;
      metadata?: Readonly<Record<string, unknown>> | undefined;
    }> = [];
    const repo: SentinelRepository = {
      beginChatRequest: () =>
        Promise.resolve({ created: true as const, requestId: crypto.randomUUID() }),
      recordDecision: () => Promise.resolve(),
      finalizeRequestOutcome: (input) => {
        finalizeCalls.push({ eventType: input.eventType, metadata: input.metadata });
        return Promise.resolve();
      },
      reapStuckRequests: () => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] }),
      getRequestById: () => Promise.resolve(null),
      getDecisionById: () => Promise.resolve(null),
      listAuditEvents: () => Promise.resolve({ items: [], nextCursor: null, limit: 25 }),
    };
    return { repo, finalizeCalls };
  }

  it('allows only policy-permitted provider, rejects unauthorized preferredProvider/openai with 403, ignores headers/model hints, and audits actual provider', async () => {
    const { provider, groqFetch, geminiFetch } = makeDualProviders();
    const { repo, finalizeCalls } = makeAuditCaptureRepo();
    const policies = createInMemoryProviderPolicyRepository([
      {
        tenantId: TENANT_A,
        applicationId: APP_A,
        allowedProviders: ['groq'],
        allowedFallbackProviders: [],
        policyVersion: 'pol-v1',
        enabled: true,
      },
      {
        tenantId: TENANT_A,
        applicationId: APP_A2,
        allowedProviders: ['gemini'],
        allowedFallbackProviders: [],
        policyVersion: 'pol-v2',
        enabled: true,
      },
    ]);

    const app = createApp({
      logger,
      provider,
      providerPolicies: policies,
      auth: { repository: makeAuthRepo() },
      repository: repo,
    });

    // 1. Authorized provider works and records actualProvider + policyVersion.
    const ok = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyApp1.plaintextKey}`)
      .set('x-vajra-provider', 'gemini')
      .set('x-preferred-provider', 'gemini')
      .send({
        model: 'openai/gpt-4o',
        messages: [{ role: 'user', content: 'Hello cleanly.' }],
        metadata: { preferredProvider: 'groq' },
      });
    expect(ok.status).toBe(200);
    expect(ok.headers['x-vajra-provider']).toBe('groq');
    expect(ok.headers['x-vajra-provider-policy-version']).toBe('pol-v1');
    expect(groqFetch).toHaveBeenCalledTimes(1);
    expect(geminiFetch).toHaveBeenCalledTimes(0);
    expect(finalizeCalls[0]?.metadata).toEqual({
      providerExecution: {
        requestedProvider: 'groq',
        selectedProvider: 'groq',
        actualProvider: 'groq',
        fallbackUsed: false,
        attemptedProviders: ['groq'],
        providerPolicyVersion: 'pol-v1',
      },
    });

    // 2. Requesting unauthorized vendor "openai" or "gemini" returns 403 provider_not_allowed (0 calls).
    const reqOpenAi = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyApp1.plaintextKey}`)
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Hello cleanly.' }],
        metadata: { preferredProvider: 'openai', allowProviderFallback: true },
      });
    expect(reqOpenAi.status).toBe(403);
    expect(reqOpenAi.body.error.code).toBe('provider_not_allowed');

    const reqGemini = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyApp1.plaintextKey}`)
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Hello cleanly.' }],
        metadata: { preferredProvider: 'gemini', allowProviderFallback: true },
      });
    expect(reqGemini.status).toBe(403);
    expect(reqGemini.body.error.code).toBe('provider_not_allowed');
    expect(geminiFetch).toHaveBeenCalledTimes(0);

    // 3. Application 2 policy overrides routing and GET /v1/providers exposes only allowed providers.
    const list1 = await request(app)
      .get('/v1/providers')
      .set('authorization', `Bearer ${keyApp1.plaintextKey}`);
    expect(list1.status).toBe(200);
    const list1Body = list1.body as { policyVersion: string; providers: Array<{ id: string }> };
    expect(list1Body.policyVersion).toBe('pol-v1');
    expect(list1Body.providers.map((p) => p.id)).toEqual(['groq']);

    const list2 = await request(app)
      .get('/v1/providers')
      .set('authorization', `Bearer ${keyApp2.plaintextKey}`);
    expect(list2.status).toBe(200);
    const list2Body = list2.body as { providers: Array<{ id: string }> };
    expect(list2Body.providers.map((p) => p.id)).toEqual(['gemini']);

    // App 2 cannot request Groq even though Groq is configured on the server.
    const app2Denied = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyApp2.plaintextKey}`)
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Hello cleanly.' }],
        metadata: { preferredProvider: 'groq' },
      });
    expect(app2Denied.status).toBe(403);
    expect(app2Denied.body.error.code).toBe('provider_not_allowed');
    expect(groqFetch).toHaveBeenCalledTimes(1);
  });

  it('enforces policy-controlled fallback (approved succeeds; unapproved blocked even with allowProviderFallback=true)', async () => {
    const { repo, finalizeCalls } = makeAuditCaptureRepo();

    // Case A: Groq 429 + Gemini explicitly in allowedFallbackProviders -> succeeds via fallback.
    const allowedSet = makeDualProviders({ groqStatus: 429 });
    const appAllowedFb = createApp({
      logger,
      provider: allowedSet.provider,
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: ['groq'],
          allowedFallbackProviders: ['gemini'],
          policyVersion: 'pol-fb-yes',
          enabled: true,
        },
      ]),
      auth: { repository: makeAuthRepo() },
      repository: repo,
    });
    const fbOk = await request(appAllowedFb)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyApp1.plaintextKey}`)
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Hello cleanly.' }],
        metadata: { preferredProvider: 'groq', allowProviderFallback: true },
      });
    expect(fbOk.status).toBe(200);
    expect(fbOk.headers['x-vajra-provider']).toBe('gemini');
    expect(fbOk.headers['x-vajra-provider-fallback']).toBe('true');
    expect(allowedSet.groqFetch).toHaveBeenCalledTimes(1);
    expect(allowedSet.geminiFetch).toHaveBeenCalledTimes(1);
    expect(finalizeCalls[0]?.metadata).toEqual({
      providerExecution: {
        requestedProvider: 'groq',
        selectedProvider: 'groq',
        actualProvider: 'gemini',
        fallbackUsed: true,
        attemptedProviders: ['groq', 'gemini'],
        providerPolicyVersion: 'pol-fb-yes',
      },
    });

    // Case B: Groq 429 + allowedFallbackProviders=[] -> NEVER calls Gemini despite caller flag.
    const deniedSet = makeDualProviders({ groqStatus: 429 });
    const appDeniedFb = createApp({
      logger,
      provider: deniedSet.provider,
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: ['groq'],
          allowedFallbackProviders: [],
          policyVersion: 'pol-fb-no',
          enabled: true,
        },
      ]),
      auth: { repository: makeAuthRepo() },
    });
    const fbNo = await request(appDeniedFb)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyApp1.plaintextKey}`)
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Hello cleanly.' }],
        metadata: { preferredProvider: 'groq', allowProviderFallback: true },
      });
    expect(fbNo.status).toBe(503);
    expect(deniedSet.groqFetch).toHaveBeenCalledTimes(1);
    expect(deniedSet.geminiFetch).toHaveBeenCalledTimes(0);
  });

  it('fails closed (403) when policy is missing, disabled, or has an empty allowlist (default-deny), and blocks external provider in unauth test mode without policy', async () => {
    const { provider, groqFetch, geminiFetch } = makeDualProviders();
    const cases: Array<{ policy: ProviderPolicy[]; code: string }> = [
      { policy: [], code: 'provider_policy_missing' },
      {
        policy: [
          {
            tenantId: TENANT_A,
            applicationId: APP_A,
            allowedProviders: ['groq'],
            allowedFallbackProviders: [],
            policyVersion: 'v1',
            enabled: false,
          },
        ],
        code: 'provider_policy_disabled',
      },
      {
        policy: [
          {
            tenantId: TENANT_A,
            applicationId: APP_A,
            allowedProviders: [],
            allowedFallbackProviders: [],
            policyVersion: 'v1',
            enabled: true,
          },
        ],
        code: 'provider_not_allowed',
      },
    ];

    for (const c of cases) {
      const app = createApp({
        logger,
        provider,
        providerPolicies: createInMemoryProviderPolicyRepository(c.policy),
        auth: { repository: makeAuthRepo() },
      });
      const res = await request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyApp1.plaintextKey}`)
        .send({ model: 'auto', messages: [{ role: 'user', content: 'Hello cleanly.' }] });
      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe(c.code);
    }

    // Even with allowUnauthenticatedForTests: true, external provider without policy fails closed.
    const unauthExternal = createApp({
      logger,
      provider,
      allowUnauthenticatedForTests: true,
    });
    const extRes = await request(unauthExternal)
      .post('/v1/chat/completions')
      .send({ model: 'auto', messages: [{ role: 'user', content: 'Hello cleanly.' }] });
    expect(extRes.status).toBe(403);
    expect(extRes.body.error.code).toBe('provider_policy_missing');
    expect(groqFetch).toHaveBeenCalledTimes(0);
    expect(geminiFetch).toHaveBeenCalledTimes(0);
  });

  it('blocks unauthorized Cortex adapters and unauthorized Lexicon embedding/rerank providers', async () => {
    const base = createDeterministicCortexAdapter();
    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: crypto.randomUUID(),
      request: { model: 'auto', messages: [{ role: 'user', content: 'hello' }] },
      dataPrincipalRef: null,
      inspections: [
        { engineVersion: '0.4.0', originalLength: 5, findings: [], obfuscationDetected: false },
      ],
      decision: {
        decisionId: crypto.randomUUID(),
        decision: 'ALLOW_UNMODIFIED',
        baseDecision: 'ALLOW_UNMODIFIED',
        route: 'agentic_analysis',
        policyVersion: 'v1',
        ruleIds: [],
        reasonCode: 'default',
        evaluatedAt: '2026-12-22T00:00:00.000Z',
      },
    });
    const gw = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: null,
      registeredPurpose: null,
      policyVersion: 'v1',
      activeRuleIds: [],
      maxToolCalls: 4,
      handlers: {
        searchLexicon: () => Promise.resolve([]),
        lookupConsent: () => Promise.resolve(state.consentSummary),
      },
    });

    const groqOnlyPolicy: ProviderPolicy = {
      tenantId: TENANT_A,
      applicationId: APP_A,
      allowedProviders: ['groq'],
      allowedFallbackProviders: [],
      policyVersion: 'v1',
      enabled: true,
    };

    const geminiSpy = vi.fn((ctx: Parameters<typeof base.runClassifier>[0]) =>
      base.runClassifier(ctx),
    );
    const authzCortex = createAuthorizedCortexAdapter(
      'gemini',
      { ...base, runClassifier: geminiSpy },
      groqOnlyPolicy,
    );
    await expect(authzCortex.runClassifier({ state, toolGateway: gw })).rejects.toThrow(
      /not authorized/,
    );
    expect(geminiSpy).not.toHaveBeenCalled();

    const failoverCortex = createFailoverCortexAdapter({
      adapters: [
        { id: 'openai', adapter: { ...base, runClassifier: geminiSpy } },
        { id: 'gemini', adapter: { ...base, runClassifier: geminiSpy } },
      ],
      providerPolicy: groqOnlyPolicy,
    });
    await expect(failoverCortex.runClassifier({ state, toolGateway: gw })).rejects.toThrow(
      /not permitted|not authorized/,
    );
    expect(geminiSpy).not.toHaveBeenCalled();

    // Embedding and reranking authorization checks.
    const rawEmbed = createLocalHashEmbeddingProvider();
    const embedSpy = vi.spyOn(rawEmbed, 'embed');
    const authzEmbed = createAuthorizedEmbeddingProvider(rawEmbed, groqOnlyPolicy);
    await expect(authzEmbed.embed(['secret policy'])).rejects.toBeInstanceOf(
      ProviderAuthorizationError,
    );
    expect(embedSpy).not.toHaveBeenCalled();

    const dummyPool = { query: vi.fn() } as unknown as Parameters<
      typeof createPostgresLexiconRetriever
    >[0]['pool'];
    const retriever = createPostgresLexiconRetriever({
      pool: dummyPool,
      embeddingProvider: rawEmbed,
      providerPolicy: {
        ...groqOnlyPolicy,
        allowedProviders: ['vajra-local-hash'],
      },
      rerankProviderId: 'unauthorized-reranker',
    });
    await expect(
      retriever.retrieve({
        tenantId: TENANT_A,
        query: 'consent policy',
        mode: 'hybrid_rrf',
        rerank: 'lexical_overlap',
        topK: 3,
        embeddingModel: 'vajra-local-hash',
        embeddingVersion: '1.0.0',
      }),
    ).rejects.toBeInstanceOf(ProviderAuthorizationError);
  });
});

describe('Pre-Phase 5 Task 2: Explicit fail-closed VAJRA_ENV test-mode guard', () => {
  const logger = createLogger({ level: 'silent', service: 'test-mode-guard' });

  it('enforces the full VAJRA_ENV x NODE_ENV startup matrix', () => {
    // Only test + test is permitted.
    expect(() => {
      assertTestBypassAllowed('test', 'test');
    }).not.toThrow();
    expect(() =>
      createApp({
        logger,
        provider: createRecordingMockProvider(),
        allowUnauthenticatedForTests: true,
        vajraEnv: 'test',
        nodeEnv: 'test',
      }),
    ).not.toThrow();

    // Every other combination fails closed at startup.
    const rejected: Array<[string | undefined, string | undefined]> = [
      ['test', 'development'],
      ['test', 'production'],
      ['production', 'production'],
      ['staging', 'production'],
      ['staging', 'test'],
      ['development', 'development'],
      [undefined, 'test'],
      ['test', undefined],
      ['prodution', 'test'],
      ['test', 'testing'],
    ];
    for (const [vajraEnv, nodeEnv] of rejected) {
      expect(() => {
        assertTestBypassAllowed(vajraEnv, nodeEnv);
      }).toThrow(UnsafeTestModeError);
      expect(() =>
        createApp({
          logger,
          allowUnauthenticatedForTests: true,
          vajraEnv,
          nodeEnv,
        }),
      ).toThrow(UnsafeTestModeError);
    }

    // Misspelled VAJRA_ENV fails central Zod startup config validation.
    expect(() => loadEnv({ VAJRA_ENV: 'prodution' })).toThrow(ConfigValidationError);
    expect(loadEnv({ VAJRA_ENV: 'staging', NODE_ENV: 'production' }).VAJRA_ENV).toBe('staging');
    expect(loadEnv({ VAJRA_ENV: 'test', NODE_ENV: 'test' }).VAJRA_ENV).toBe('test');
  });

  it('keeps test environment without bypass fail-closed (401) and production with API-key auth operational', async () => {
    const noBypassApp = createApp({
      logger,
      provider: createRecordingMockProvider(),
      vajraEnv: 'test',
      nodeEnv: 'test',
    });
    const res = await request(noBypassApp)
      .post('/v1/chat/completions')
      .send({ model: 'm', messages: [{ role: 'user', content: 'hi' }] });
    expect(res.status).toBe(401);

    const dummyAuth: ApiKeyLookupRepository = { findByPrefix: () => Promise.resolve(null) };
    expect(() =>
      createApp({
        logger,
        auth: { repository: dummyAuth },
        vajraEnv: 'production',
        nodeEnv: 'production',
      }),
    ).not.toThrow();
  });
});
