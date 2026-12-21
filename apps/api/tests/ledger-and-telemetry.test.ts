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
import { createLogger, createScrubbedSentryReporter, createTelemetryRecorder } from '@vajra/config';
import { createInMemoryProviderPolicyRepository } from '@vajra/database';
import {
  anchorTenantLedgerBatch,
  createInMemoryLedgerRepository,
  createInMemoryWormAnchorSink,
  createLedgerRootSigner,
  createLedgerRootVerifier,
  type LedgerRepository,
} from '@vajra/ledger';
import { computeVerhoeffCheckDigit } from '@vajra/pii-engine';
import { createRecordingMockProvider } from '@vajra/testkit';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_A = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_CHAT_ONLY = 'aaaa2222-2222-4222-8222-222222222222';

describe('Sentinel Phase 6 Ledger verification, metrics, trace correlation, and fail-closed append', () => {
  const logger = createLogger({ level: 'silent' });
  const keyFull = generateApiKey();
  const keyNoAudit = generateApiKey();
  let hFull = '';
  let hNoAudit = '';

  beforeAll(async () => {
    [hFull, hNoAudit] = await Promise.all([
      hashApiKeySecret(keyFull.keySecret),
      hashApiKeySecret(keyNoAudit.keySecret),
    ]);
  });

  function makeAuth(): ApiKeyLookupRepository {
    const map = new Map<string, ApiKeyLookupRecord>([
      [
        keyFull.keyPrefix,
        {
          apiKeyId: KEY_A,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hFull,
          scopes: ['chat:complete', 'audit:read'],
          allowedPurposes: ['general_qa'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        keyNoAudit.keyPrefix,
        {
          apiKeyId: KEY_CHAT_ONLY,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hNoAudit,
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
    return { findByPrefix: (p) => Promise.resolve(map.get(p) ?? null) };
  }

  it('correlates traceparent across HTTP, spans, metrics, and hash-chained anchored Ledger without PII leaks', async () => {
    const ledgerRepo = createInMemoryLedgerRepository();
    const sink = createInMemoryWormAnchorSink();
    const pair = crypto.generateKeyPairSync('ed25519');
    const signer = createLedgerRootSigner({
      keyId: 'k1',
      privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    const verifier = createLedgerRootVerifier({
      publicKeysByKeyId: {
        k1: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      },
    });
    const telemetry = createTelemetryRecorder({ serviceName: 'vajra-api-test' });
    const mockProvider = createRecordingMockProvider();

    const app = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: ['recording-mock-provider'],
          allowedFallbackProviders: [],
          policyVersion: 'v1',
          enabled: true,
        },
      ]),
      auth: { repository: makeAuth() },
      ledger: { repository: ledgerRepo, rootVerifier: verifier, anchorSink: sink },
      telemetry,
      errorReporter: createScrubbedSentryReporter(),
    });

    const incomingTraceId = 'f'.repeat(32);
    const traceparent = `00-${incomingTraceId}-${'1'.repeat(16)}-01`;
    const r = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .set('traceparent', traceparent)
      .send({
        model: 'synthetic-model',
        messages: [{ role: 'user', content: 'Check PAN ABCPZ1234K safely.' }],
        metadata: { purpose: 'general_qa' },
      });
    expect(r.status).toBe(200);
    expect(r.headers['x-trace-id']).toBe(incomingTraceId);
    expect(r.headers['traceparent']).toMatch(new RegExp(`^00-${incomingTraceId}-[a-f0-9]{16}-01$`));

    // Anchor event #1 externally.
    await anchorTenantLedgerBatch({
      tenantId: TENANT_A,
      fromSeq: 1,
      toSeq: 1,
      readRepository: ledgerRepo,
      writeRepository: ledgerRepo,
      signer,
      anchorSink: sink,
    });

    // Scope enforcement on ledger & metrics endpoints.
    expect(
      (
        await request(app)
          .get('/v1/ledger/verify')
          .set('authorization', `Bearer ${keyNoAudit.plaintextKey}`)
      ).status,
    ).toBe(403);
    expect(
      (
        await request(app)
          .get('/v1/metrics')
          .set('authorization', `Bearer ${keyNoAudit.plaintextKey}`)
      ).status,
    ).toBe(403);

    const eventsRes = await request(app)
      .get('/v1/ledger/events')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`);
    expect(eventsRes.status).toBe(200);
    expect(eventsRes.body.items).toHaveLength(1);
    expect(eventsRes.body.items[0]?.traceId).toBe(incomingTraceId);
    expect(JSON.stringify(eventsRes.body)).not.toContain('ABCPZ1234K');

    const verifyRes = await request(app)
      .get('/v1/ledger/verify')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.headers['x-vajra-ledger-intact']).toBe('true');
    expect(verifyRes.body.intact).toBe(true);
    expect(verifyRes.body.verifiedAnchorCount).toBe(1);

    const metricsRes = await request(app)
      .get('/v1/metrics')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`);
    expect(metricsRes.status).toBe(200);
    expect(metricsRes.text).toContain('vajra_requests_total');
    expect(metricsRes.text).toContain('vajra_redactions_total 1');
    expect(metricsRes.text).not.toContain('ABCPZ1234K');

    expect(JSON.stringify(telemetry.getSpans())).not.toContain('ABCPZ1234K');
    expect(telemetry.getSpans().some((s) => s.traceId === incomingTraceId)).toBe(true);
  });

  it('fails closed with 503 when Ledger append fails on a blocked/review decision', async () => {
    const failingLedger: LedgerRepository = {
      appendEvent: vi.fn(() => Promise.reject(new Error('ledger_down'))),
      listEvents: () => Promise.resolve({ items: [], nextAfterSeq: null, limit: 25 }),
      listAllEvents: () => Promise.resolve([]),
      listEventsInRange: () => Promise.resolve([]),
      recordAnchor: vi.fn(() => Promise.reject(new Error('down'))),
      listAnchors: () => Promise.resolve([]),
    };
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      providerPolicies: createInMemoryProviderPolicyRepository([
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: ['recording-mock-provider'],
          allowedFallbackProviders: [],
          policyVersion: 'v1',
          enabled: true,
        },
      ]),
      auth: { repository: makeAuth() },
      ledger: { repository: failingLedger },
    });

    const validAadhaar = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;
    const res = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyFull.plaintextKey}`)
      .send({
        model: 'synthetic-model',
        messages: [{ role: 'user', content: `Verify Aadhaar ${validAadhaar}.` }],
        metadata: { purpose: 'general_qa' },
      });
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('persistence_unavailable');
    expect(mockProvider.getCallCount()).toBe(0);
  });
});
