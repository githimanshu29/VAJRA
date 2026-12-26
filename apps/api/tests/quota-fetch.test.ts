import express from 'express';
import request from 'supertest';
import { it, expect, vi } from 'vitest';
import { createQuotaFetch, retryAfterMs } from '../src/providers/quota-fetch.js';
import { createSharedQuotaLimiter } from '../src/middleware/limits.js';
import {
  createFailoverLlmProvider,
  createOpenAiCompatibleProvider,
} from '../src/providers/openai-compatible-provider.js';

const input = {
  requestId: 'r',
  decisionId: 'd',
  endpoint: 'test',
  payload: { model: 'primary-model', messages: [{ role: 'user' as const, content: 'hello' }] },
};
it('applies Retry-After in both formats with bounded pauses', () => {
  const now = Date.UTC(2026, 0, 1);
  expect(retryAfterMs('13', 100, now)).toBe(13000);
  expect(retryAfterMs(new Date(now + 9000).toUTCString(), 100, now)).toBe(9000);
  expect(retryAfterMs('unknown', 123, now)).toBe(123);
  expect(retryAfterMs('90000', 100, now)).toBe(3600000);
});
it('shares cooldown between chat and agent fetches without sending the second request', async () => {
  const quotas = {
    takeProvider: vi.fn().mockResolvedValueOnce(0).mockResolvedValueOnce(1250),
    pauseProvider: vi.fn().mockResolvedValue(undefined),
  };
  const send = vi.fn<typeof fetch>(() =>
    Promise.resolve(new Response(null, { status: 429, headers: { 'retry-after': '12' } })),
  );
  const chat = createQuotaFetch('groq', quotas, 60000, send);
  const agent = createQuotaFetch('groq', quotas, 60000, send);
  expect((await chat('https://example.test')).status).toBe(429);
  expect(quotas.pauseProvider).toHaveBeenCalledWith('groq', 12000);
  const local = await agent('https://example.test');
  expect(local.status).toBe(429);
  expect(local.headers.get('retry-after')).toBe('2');
  expect(send).toHaveBeenCalledTimes(1);
});
it('denies dispatch if the store is down or cancellation occurs during admission', async () => {
  const cancel = new AbortController();
  const send = vi.fn<typeof fetch>();
  const guarded = createQuotaFetch(
    'gemini',
    {
      takeProvider: vi
        .fn()
        .mockRejectedValueOnce(new Error('outage'))
        .mockImplementationOnce(() => {
          cancel.abort();
          return Promise.resolve(0);
        }),
      pauseProvider: vi.fn(),
    },
    30000,
    send,
  );
  await expect(guarded('https://example.test')).rejects.toThrow('outage');
  await expect(guarded('https://example.test', { signal: cancel.signal })).rejects.toThrow();
  expect(send).not.toHaveBeenCalled();
});
it('fails a pinned provider during cooldown and selects the fallback model on authorized requests', async () => {
  const primary = vi.fn<typeof fetch>(() => Promise.resolve(new Response(null, { status: 429 })));
  const fallback = vi.fn<typeof fetch>(() =>
    Promise.resolve(Response.json({ choices: [{ message: { content: 'ok' } }] })),
  );
  const provider = createFailoverLlmProvider({
    providers: (
      [
        ['groq', primary],
        ['gemini', fallback],
      ] as const
    ).map(([providerId, fetchImpl]) =>
      createOpenAiCompatibleProvider({
        providerId,
        apiKey: 'fake',
        baseUrl: 'https://example.test',
        defaultModel: providerId + '-model',
        fetchImpl,
      }),
    ),
  });
  const pinned = {
    ...input,
    preferredProvider: 'groq',
    authorizedProviders: ['groq'],
    allowFallback: false,
  };
  await expect(provider.complete(pinned)).rejects.toThrow();
  await expect(provider.complete(pinned)).rejects.toThrow();
  const result = await provider.complete({
    ...input,
    preferredProvider: 'groq',
    authorizedProviders: ['groq', 'gemini'],
    allowedFallbackProviders: ['gemini'],
  });
  expect(result.model).toBe('gemini-model');
  expect(primary).toHaveBeenCalledTimes(1);
  expect(fallback).toHaveBeenCalledTimes(1);
  expect(fallback.mock.calls[0]?.[1]?.redirect).toBe('error');
});
it('times out while reading the upstream chat body', async () => {
  const provider = createOpenAiCompatibleProvider({
    providerId: 'groq',
    apiKey: 'fake',
    baseUrl: 'https://example.test',
    defaultModel: 'default',
    timeoutMs: 50,
    fetchImpl: (_, init) =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            start(controller) {
              init?.signal?.addEventListener('abort', () => {
                controller.error(new Error('timeout'));
              });
            },
          }),
        ),
      ),
  });
  await expect(provider.complete(input)).rejects.toMatchObject({ retryable: true });
});
it('responds with retry timing or a safe outage error before executing a route', async () => {
  const takeRequest = vi
    .fn()
    .mockResolvedValueOnce({ scope: 'key', retryMs: 2501 })
    .mockRejectedValueOnce(new Error('db internal detail'))
    .mockResolvedValueOnce(null);
  const app = express();
  app.use((_req, res, next) => {
    res.locals['auth'] = { tenantId: 'tenant', apiKeyId: 'id' };
    next();
  });
  app.use(createSharedQuotaLimiter({ takeRequest }, () => 'test'));
  app.get('/', (_req, res) => {
    res.sendStatus(204);
  });
  await request(app).get('/').expect(429).expect('retry-after', '3');
  const outage = await request(app).get('/').expect(503);
  expect(outage.text).not.toContain('internal detail');
  await request(app).get('/').expect(204);
  expect(takeRequest).toHaveBeenCalledWith('tenant', 'id');
});
