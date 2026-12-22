import crypto from 'node:crypto';
import type http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import {
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import {
  createInMemoryDeletionRepository,
  createInMemoryProviderPolicyRepository,
} from '@vajra/database';
import { createInMemoryLedgerRepository } from '@vajra/ledger';
import { createVajraClient, createVajraExpressMiddleware, VajraApiError } from '@vajra/sdk';
import { createRecordingMockProvider } from '@vajra/testkit';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_ID = 'aaaa1111-1111-4111-8111-111111111111';

describe('@vajra/sdk client and Express middleware demo', () => {
  const apiKey = generateApiKey();
  let server: http.Server;
  let baseUrl = '';

  beforeAll(async () => {
    const keyHash = await hashApiKeySecret(apiKey.keySecret);
    const authRepo: ApiKeyLookupRepository = {
      findByPrefix: (p) =>
        Promise.resolve(
          p === apiKey.keyPrefix
            ? ({
                apiKeyId: KEY_ID,
                tenantId: TENANT_A,
                applicationId: APP_A,
                keyHash,
                scopes: ['chat:complete', 'audit:read', 'deletions:write', 'deletions:read'],
                allowedPurposes: ['sdk_demo'],
                keyStatus: 'active',
                expiresAt: null,
                rotationExpiresAt: null,
                tenantStatus: 'active',
                applicationStatus: 'active',
              } satisfies ApiKeyLookupRecord)
            : null,
        ),
    };

    const app = createApp({
      logger: createLogger({ level: 'silent' }),
      provider: createRecordingMockProvider({ responseText: 'SDK OK' }),
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: ['recording-mock-provider'],
          allowedFallbackProviders: [],
          policyVersion: 'sdk-v1',
          enabled: true,
        },
      ]),
      auth: { repository: authRepo },
      ledger: { repository: createInMemoryLedgerRepository() },
      deletions: createInMemoryDeletionRepository(),
      principalRefSecret: crypto.randomBytes(32),
    });

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr !== null && typeof addr !== 'string') {
          baseUrl = `http://127.0.0.1:${String(addr.port)}`;
        }
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
    });
  });

  it('calls chat, providers, ledger verify, and deletion lifecycle end-to-end with Express middleware', async () => {
    const client = createVajraClient({ baseUrl, apiKey: apiKey.plaintextKey });

    const providers = await client.listProviders();
    expect(providers.policyVersion).toBe('sdk-v1');

    const chat = await client.chatCompletions({
      model: 'synthetic-model',
      messages: [{ role: 'user', content: 'Hello from SDK with PAN ABCPZ1234K.' }],
      metadata: { purpose: 'sdk_demo' },
    });
    expect(chat.kind).toBe('completed');

    const verified = await client.verifyLedger();
    expect(verified.intact).toBe(true);
    expect(verified.verifiedEventCount).toBe(1);

    const del = await client.createDeletionRequest({
      dataPrincipalRef: 'sdk-user-42',
      idempotencyKey: 'sdk-del-1',
      reasonCode: 'data_principal_erasure',
    });
    expect(del.idempotentReplay).toBe(false);
    expect(del.job.providerDeletionClaimed).toBe(false);

    const fetched = await client.getDeletionRequest(del.job.id);
    expect(fetched.status).toBe('queued');

    // Express middleware forwards allowed prompt and fails closed on unauthorized provider.
    const mw = createVajraExpressMiddleware({
      client,
      buildChatRequest: (req) => ({
        model: 'synthetic-model',
        messages: [{ role: 'user', content: 'Middleware check.' }],
        metadata: {
          purpose: 'sdk_demo',
          ...(req.headers['x-test-provider'] === 'openai' ? { preferredProvider: 'openai' } : {}),
        },
      }),
    });

    let nextCalled = false;
    const reqOk = { headers: {} };
    let statusCode = 200;
    let jsonBody: unknown;
    const res = {
      status(code: number) {
        statusCode = code;
        return this;
      },
      json(body: unknown) {
        jsonBody = body;
      },
    };
    await mw(reqOk, res, () => {
      nextCalled = true;
    });
    expect(nextCalled).toBe(true);

    nextCalled = false;
    await mw({ headers: { 'x-test-provider': 'openai' } }, res, () => {
      nextCalled = true;
    });
    expect(nextCalled).toBe(false);
    expect(statusCode).toBe(403);
    expect((jsonBody as { error: { code: string } }).error.code).toBe('provider_not_allowed');

    await expect(
      client.chatCompletions({
        model: 'synthetic-model',
        messages: [{ role: 'user', content: 'Hi' }],
        metadata: { preferredProvider: 'openai' },
      }),
    ).rejects.toBeInstanceOf(VajraApiError);
  });
});
