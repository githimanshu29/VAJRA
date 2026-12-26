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
import { createLogger } from '@vajra/config';
import {
  CortexAdapterError,
  createCortexToolGateway,
  createFailoverCortexAdapter,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import { createInMemoryProviderPolicyRepository } from '@vajra/database';
import type { ProviderPolicy } from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_A_ID = 'aaaa1111-1111-4111-8111-111111111111';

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

function makeCortexStub(
  id: string,
  behavior: 'ok' | 'rate_limit',
  calls: string[],
): CortexModelAdapter {
  const handle = () => {
    calls.push(id);
    if (behavior === 'rate_limit') {
      return Promise.reject(
        new CortexAdapterError('execution_failure', 'provider_http_429', 'Rate limited', true),
      );
    }
    return Promise.resolve({
      output: {
        recommendedDecision: 'REQUIRE_HUMAN_APPROVAL',
        riskScore: 0.72,
        confidence: 0.9,
        reasonCode: 'stub_review',
        findings: [],
        rationale: 'Stub evaluation.',
      },
      tokensUsed: 20,
      inputTokens: 10,
      outputTokens: 10,
      latencyMs: 5,
    });
  };
  return {
    adapterId: id,
    adapterVersion: '1.0.0',
    runClassifier: handle,
    runPolicyAnalyst: handle,
    runRiskAssessor: handle,
    runRemediation: handle,
  };
}

describe('P0 Cortex failover provider governance (main path + agentic_analysis)', () => {
  const logger = createLogger({ level: 'silent', service: 'cortex-failover-gov' });
  const keyA = generateApiKey();
  let hashA = '';

  beforeAll(async () => {
    hashA = await hashApiKeySecret(keyA.keySecret);
  });

  function makeAuthRepo(): ApiKeyLookupRepository {
    const rec: ApiKeyLookupRecord = {
      apiKeyId: KEY_A_ID,
      tenantId: TENANT_A,
      applicationId: APP_A,
      keyHash: hashA,
      scopes: ['chat:complete'],
      allowedPurposes: ['kyc_support'],
      keyStatus: 'active',
      expiresAt: null,
      rotationExpiresAt: null,
      tenantStatus: 'active',
      applicationStatus: 'active',
    };
    return { findByPrefix: (p) => Promise.resolve(p === keyA.keyPrefix ? rec : null) };
  }

  it.each([false, true])(
    'keeps Gemini out when forbidden by tenant or caller (tenant allows fallback %s)',
    async (tenantAllowsFallback) => {
      const groqFetch = vi.fn<typeof fetch>(() =>
        Promise.resolve(new Response('rate_limited', { status: 429 })),
      );
      const geminiFetch = vi.fn<typeof fetch>(() =>
        Promise.resolve(makeOkJson('gemini-2.5-flash', 'should never be called')),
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

      const cortexCalls: string[] = [];
      const app = createApp({
        logger,
        provider,
        providerPolicies: createInMemoryProviderPolicyRepository([
          {
            tenantId: TENANT_A,
            applicationId: APP_A,
            allowedProviders: ['groq'],
            allowedFallbackProviders: tenantAllowsFallback ? ['gemini'] : [],
            policyVersion: 'pol-groq-only',
            enabled: true,
          },
        ]),
        auth: { repository: makeAuthRepo() },
        cortex: {
          adapters: [
            { id: 'groq', adapter: makeCortexStub('groq', 'rate_limit', cortexCalls) },
            { id: 'gemini', adapter: makeCortexStub('gemini', 'ok', cortexCalls) },
          ],
          cooldownMs: 60_000,
        },
      });

      // 1. Trigger agentic_analysis via obfuscated PAN -> Groq 429 -> fails closed (202), ZERO Gemini calls!
      const obfPan = Array.from('ABCPZ1234K').join('\u200B');
      const agentRes = await request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyA.plaintextKey}`)
        .send({
          model: 'auto',
          messages: [{ role: 'user', content: `Verify ${obfPan} please.` }],
          metadata: { purpose: 'kyc_support', allowProviderFallback: false },
        });

      expect(agentRes.status).toBe(202);
      expect(agentRes.body.ruleIds).toContain('VAJRA-P4-CORTEX-FAILCLOSED-001');
      expect(cortexCalls.length).toBeGreaterThan(0);
      expect(cortexCalls).not.toContain('gemini');
      expect(groqFetch).toHaveBeenCalledTimes(0);
      expect(geminiFetch).toHaveBeenCalledTimes(0);

      // 2. Main chat path -> Groq 429 -> fails closed (502/503), ZERO Gemini calls!
      const chatRes = await request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyA.plaintextKey}`)
        .send({
          model: 'auto',
          messages: [{ role: 'user', content: 'Clean prompt without PII.' }],
          metadata: { purpose: 'kyc_support', allowProviderFallback: !tenantAllowsFallback },
        });
      expect(chatRes.status).toBeGreaterThanOrEqual(500);
      expect(groqFetch).toHaveBeenCalledTimes(1);
      expect(geminiFetch).toHaveBeenCalledTimes(0);
    },
  );

  it('allows authorized fallback provider even after primary enters cooldown (fixes shifted-index role bug)', async () => {
    const policy: ProviderPolicy = {
      tenantId: TENANT_A,
      applicationId: APP_A,
      allowedProviders: ['groq'],
      allowedFallbackProviders: ['gemini'],
      policyVersion: 'pol-groq-fb-gemini',
      enabled: true,
    };
    const calls: string[] = [];
    const cooldownState = new Map<string, number>();
    const adapter = createFailoverCortexAdapter({
      adapters: [
        { id: 'groq', adapter: makeCortexStub('groq', 'rate_limit', calls) },
        { id: 'gemini', adapter: makeCortexStub('gemini', 'ok', calls) },
      ],
      providerPolicy: policy,
      cooldownMs: 60_000,
      cooldownState,
    });

    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: crypto.randomUUID(),
      request: { model: 'auto', messages: [{ role: 'user', content: 'Verify obfuscated ref.' }] },
      dataPrincipalRef: null,
      inspections: [],
      decision: {
        decisionId: crypto.randomUUID(),
        decision: 'REQUIRE_HUMAN_APPROVAL',
        baseDecision: 'REQUIRE_HUMAN_APPROVAL',
        route: 'agentic_analysis',
        policyVersion: 'phase2-deterministic-v0.2.0',
        ruleIds: [],
        reasonCode: 'obfuscated_pii_requires_review',
        evaluatedAt: new Date().toISOString(),
      },
    });
    const toolGateway = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: null,
      registeredPurpose: null,
      policyVersion: 'phase2-deterministic-v0.2.0',
      activeRuleIds: [],
      maxToolCalls: 2,
      handlers: {
        searchLexicon: () => Promise.resolve([]),
        lookupConsent: () =>
          Promise.resolve({
            hasActiveConsent: false,
            consentStatus: 'missing',
            purpose: 'kyc_support',
            source: 'structured_db',
          }),
      },
    });
    const ctx = { state, toolGateway };

    // Call 1: Groq 429 -> fails over to authorized fallback Gemini & puts Groq on cooldown.
    const r1 = await adapter.runClassifier(ctx);
    expect(r1.tokensUsed).toBe(20);
    expect(calls).toEqual(['groq', 'gemini']);

    // Call 2 (Groq still cooling down, so Gemini shifts to index 0!):
    // MUST still succeed using Gemini's TRUE role (`fallback`), NOT throw security_boundary!
    const r2 = await adapter.runClassifier(ctx);
    expect(r2.tokensUsed).toBe(20);
    expect(calls).toEqual(['groq', 'gemini', 'gemini']);
  });
});
