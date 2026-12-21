import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createLogger } from '@vajra/config';
import { createInMemoryProviderPolicyRepository } from '@vajra/database';
import {
  CortexAdapterError,
  createDeterministicCortexAdapter,
  createFailoverCortexAdapter,
  sanitizeCortexState,
  createCortexToolGateway,
} from '@vajra/cortex';
import { providersListResponseSchema } from '@vajra/shared-types';
import { createApp } from '../src/app.js';
import {
  createFailoverLlmProvider,
  createOpenAiCompatibleProvider,
} from '../src/providers/openai-compatible-provider.js';

function makeOkJson(model: string, content: string): Response {
  return new Response(
    JSON.stringify({
      id: `cmpl-${model}`,
      object: 'chat.completion',
      created: 1_766_000_000,
      model,
      choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 12, completion_tokens: 6, total_tokens: 18 },
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

describe('Groq <-> Gemini multi-provider failover and UI selection', () => {
  it('auto-fails over from Groq (429) to Gemini, skips cooling Groq on next call, strips internal metadata, and exposes safe GET /v1/providers', async () => {
    const groqFetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(new Response('rate_limited', { status: 429 })),
    );
    const geminiFetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(makeOkJson('gemini-2.5-flash', 'Hello from Gemini backup')),
    );

    const provider = createFailoverLlmProvider({
      providers: [
        createOpenAiCompatibleProvider({
          providerId: 'groq',
          baseUrl: 'https://api.groq.com/openai/v1',
          apiKey: 'gsk_secret_never_exposed',
          defaultModel: 'llama-3.3-70b-versatile',
          fetchImpl: groqFetch,
        }),
        createOpenAiCompatibleProvider({
          providerId: 'gemini',
          baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai/',
          apiKey: 'AIza_secret_never_exposed',
          defaultModel: 'gemini-2.5-flash',
          fetchImpl: geminiFetch,
        }),
      ],
      defaultProvider: 'auto',
      cooldownMs: 60_000,
      logger: createLogger({ level: 'silent' }),
    });

    const app = createApp({
      logger: createLogger({ level: 'silent' }),
      provider,
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: '00000000-0000-4000-8000-000000000000',
          applicationId: '00000000-0000-4000-8000-000000000001',
          allowedProviders: ['groq', 'gemini'],
          allowedFallbackProviders: ['gemini'],
          policyVersion: 'test-v1',
          enabled: true,
        },
      ]),
      allowUnauthenticatedForTests: true,
    });

    // Call 1: Groq hits 429 -> seamless failover to Gemini with default Gemini model.
    const r1 = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Say hello safely.' }],
        metadata: { preferredProvider: 'groq' },
      });
    expect(r1.status).toBe(200);
    expect(r1.headers['x-vajra-provider']).toBe('gemini');
    expect(r1.headers['x-vajra-provider-fallback']).toBe('true');
    expect(groqFetch).toHaveBeenCalledTimes(1);
    expect(geminiFetch).toHaveBeenCalledTimes(1);

    const rawSent = geminiFetch.mock.calls[0]?.[1]?.body;
    const sentStr = typeof rawSent === 'string' ? rawSent : '';
    expect(sentStr).toContain('"model":"gemini-2.5-flash"');
    expect(sentStr).not.toContain('preferredProvider');
    expect(sentStr).not.toContain('metadata');

    // GET /v1/providers exposes cooldown status and NEVER leaks API keys.
    const statusRes = await request(app).get('/v1/providers');
    expect(statusRes.status).toBe(200);
    const parsedList = providersListResponseSchema.parse(statusRes.body);
    expect(parsedList.providers.find((p) => p.id === 'groq')?.status).toBe('cooldown');
    expect(parsedList.providers.find((p) => p.id === 'gemini')?.status).toBe('available');
    expect(JSON.stringify(statusRes.body)).not.toContain('gsk_secret');
    expect(JSON.stringify(statusRes.body)).not.toContain('AIza_secret');

    // Call 2: Cooling Groq is skipped automatically without wasting a request.
    const r2 = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Second prompt.' }],
      });
    expect(r2.status).toBe(200);
    expect(r2.headers['x-vajra-provider']).toBe('gemini');
    expect(groqFetch).toHaveBeenCalledTimes(1);
    expect(geminiFetch).toHaveBeenCalledTimes(2);
  });

  it('honors explicit UI selection and allowProviderFallback=false, and runs Output DLP on failover response', async () => {
    const groqFetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(new Response('quota_exceeded', { status: 429 })),
    );
    const geminiFetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(makeOkJson('gemini-2.5-flash', 'Echoed PAN ABCPZ1234K here.')),
    );

    const provider = createFailoverLlmProvider({
      providers: [
        createOpenAiCompatibleProvider({
          providerId: 'groq',
          baseUrl: 'https://api.groq.com/openai/v1',
          apiKey: 'gsk_test',
          defaultModel: 'llama-3.3-70b-versatile',
          fetchImpl: groqFetch,
        }),
        createOpenAiCompatibleProvider({
          providerId: 'gemini',
          baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai/',
          apiKey: 'AIza_test',
          defaultModel: 'gemini-2.5-flash',
          fetchImpl: geminiFetch,
        }),
      ],
      defaultProvider: 'groq',
      cooldownMs: 0,
    });

    const app = createApp({
      logger: createLogger({ level: 'silent' }),
      provider,
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: '00000000-0000-4000-8000-000000000000',
          applicationId: '00000000-0000-4000-8000-000000000001',
          allowedProviders: ['groq', 'gemini'],
          allowedFallbackProviders: ['gemini'],
          policyVersion: 'test-v1',
          enabled: true,
        },
      ]),
      allowUnauthenticatedForTests: true,
    });

    // Strict pin to Groq with allowProviderFallback: false returns 503 instead of calling Gemini.
    const pinned = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Pinned request.' }],
        metadata: { preferredProvider: 'groq', allowProviderFallback: false },
      });
    expect(pinned.status).toBe(503);
    expect(geminiFetch).toHaveBeenCalledTimes(0);

    // Explicit UI selection of Gemini masks leaked PAN via Output DLP.
    const gem = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'auto',
        messages: [{ role: 'user', content: 'Ask Gemini directly.' }],
        metadata: { preferredProvider: 'gemini' },
      });
    expect(gem.status).toBe(200);
    expect(gem.headers['x-vajra-provider']).toBe('gemini');
    expect(gem.headers['x-vajra-provider-fallback']).toBe('false');
    expect(gem.headers['x-vajra-output-redacted']).toBe('true');
    const bodyText = JSON.stringify(gem.body);
    expect(bodyText).not.toContain('ABCPZ1234K');
  });

  it('fails over Cortex adapter on 429 but NEVER fails over on security_boundary errors', async () => {
    const base = createDeterministicCortexAdapter();
    const state = sanitizeCortexState({
      tenantId: '11111111-1111-4111-8111-111111111111',
      requestId: 'aaaa3333-3333-4333-8333-333333333333',
      request: { model: 'auto', messages: [{ role: 'user', content: 'hi' }] },
      dataPrincipalRef: null,
      inspections: [
        { engineVersion: '0.4.0', originalLength: 2, findings: [], obfuscationDetected: false },
      ],
      decision: {
        decisionId: 'bbbb4444-4444-4444-8444-444444444444',
        decision: 'ALLOW_UNMODIFIED',
        baseDecision: 'ALLOW_UNMODIFIED',
        route: 'agentic_analysis',
        policyVersion: 'phase2-deterministic-v0.2.0',
        ruleIds: [],
        reasonCode: 'default',
        evaluatedAt: '2026-12-21T00:00:00.000Z',
      },
    });
    const gw = createCortexToolGateway({
      tenantId: state.tenantId,
      jurisdiction: 'IN',
      dataPrincipalRef: null,
      registeredPurpose: null,
      policyVersion: state.policyVersion,
      activeRuleIds: [],
      maxToolCalls: 4,
      handlers: {
        searchLexicon: () => Promise.resolve([]),
        lookupConsent: () => Promise.resolve(state.consentSummary),
      },
    });

    const gemSpy = vi.fn((ctx: Parameters<typeof base.runClassifier>[0]) =>
      base.runClassifier(ctx),
    );
    const failover = createFailoverCortexAdapter({
      adapters: [
        {
          id: 'groq',
          adapter: {
            ...base,
            runClassifier: () =>
              Promise.reject(
                new CortexAdapterError('recoverable_model', 'provider_http_429', '429', true),
              ),
          },
        },
        { id: 'gemini', adapter: { ...base, runClassifier: gemSpy } },
      ],
      cooldownMs: 60_000,
    });
    const ok = await failover.runClassifier({ state, toolGateway: gw });
    expect(ok.tokensUsed).toBeGreaterThan(0);
    expect(gemSpy).toHaveBeenCalledTimes(1);

    const gemSecSpy = vi.fn((ctx: Parameters<typeof base.runClassifier>[0]) =>
      base.runClassifier(ctx),
    );
    const secFailover = createFailoverCortexAdapter({
      adapters: [
        {
          id: 'groq',
          adapter: {
            ...base,
            runClassifier: () =>
              Promise.reject(
                new CortexAdapterError('security_boundary', 'unauthorized_tool', 'denied', false),
              ),
          },
        },
        { id: 'gemini', adapter: { ...base, runClassifier: gemSecSpy } },
      ],
    });
    await expect(secFailover.runClassifier({ state, toolGateway: gw })).rejects.toThrow('denied');
    expect(gemSecSpy).not.toHaveBeenCalled();
  });
});
