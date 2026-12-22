import crypto from 'node:crypto';
import request from 'supertest';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createApp } from '@vajra/api';
import {
  createVerifiedKeyCache,
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import { createDeterministicCortexAdapter } from '@vajra/cortex';
import {
  createInMemoryConsentRepository,
  createInMemoryGovernanceAdminRepository,
  deriveDataPrincipalRef,
  type ConsentRepository,
} from '@vajra/database';
import { createInMemoryLedgerRepository } from '@vajra/ledger';
import { createRecordingMockProvider } from '@vajra/testkit';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const APP_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const KEY_ADMIN_ID = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_READ_ID = 'aaaa2222-2222-4222-8222-222222222222';
const KEY_CHAT_ID = 'aaaa3333-3333-4333-8333-333333333333';
const PRINCIPAL_SECRET = crypto.randomBytes(32);

describe('Governance Admin APIs (provider_policies & allowed_purposes) & live Postgres consent lookup', () => {
  const logger = createLogger({ level: 'silent', service: 'gov-admin-test' });
  const adminKey = generateApiKey();
  const readKey = generateApiKey();
  const chatKey = generateApiKey();
  let adminHash: string;
  let readHash: string;
  let chatHash: string;

  beforeAll(async () => {
    [adminHash, readHash, chatHash] = await Promise.all([
      hashApiKeySecret(adminKey.keySecret),
      hashApiKeySecret(readKey.keySecret),
      hashApiKeySecret(chatKey.keySecret),
    ]);
  });

  function makeAuthRepo(): ApiKeyLookupRepository {
    const records = new Map<string, ApiKeyLookupRecord>([
      [
        adminKey.keyPrefix,
        {
          apiKeyId: KEY_ADMIN_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: adminHash,
          scopes: ['admin:policies:read', 'admin:policies:write', 'chat:complete'],
          allowedPurposes: ['kyc_support'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        readKey.keyPrefix,
        {
          apiKeyId: KEY_READ_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: readHash,
          scopes: ['admin:policies:read'],
          allowedPurposes: [],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        chatKey.keyPrefix,
        {
          apiKeyId: KEY_CHAT_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: chatHash,
          scopes: ['chat:complete'],
          allowedPurposes: ['kyc_support'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
    ]);
    return {
      findByPrefix: (prefix) => Promise.resolve(records.get(prefix) ?? null),
    };
  }

  it('enforces scopes, tenant isolation, strict schema, auth-cache clear, fail-closed 503, and Ledger audit on admin routes', async () => {
    const govRepo = createInMemoryGovernanceAdminRepository({
      applications: [
        { tenantId: TENANT_A, applicationId: APP_A, allowedPurposes: ['kyc_support'] },
        { tenantId: TENANT_B, applicationId: APP_B, allowedPurposes: ['billing'] },
      ],
      policies: [
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: ['groq'],
          allowedFallbackProviders: [],
          policyVersion: 'pp-v1',
          enabled: true,
        },
      ],
    });
    const ledger = createInMemoryLedgerRepository();
    const cache = createVerifiedKeyCache({ ttlMs: 60_000 });
    const clearSpy = vi.spyOn(cache, 'clear');

    // App with adminRepository wired
    const app = createApp({
      logger,
      auth: { repository: makeAuthRepo(), cache },
      providerPolicies: govRepo,
      governance: { readRepository: govRepo, adminRepository: govRepo },
      ledger: { repository: ledger },
      provider: createRecordingMockProvider(),
    });

    // Missing admin scopes -> 403
    await request(app)
      .get(`/v1/admin/provider-policies/${APP_A}`)
      .set('Authorization', `Bearer ${chatKey.plaintextKey}`)
      .expect(403);
    await request(app)
      .put(`/v1/admin/provider-policies/${APP_A}`)
      .set('Authorization', `Bearer ${readKey.plaintextKey}`)
      .send({
        allowedProviders: ['groq'],
        allowedFallbackProviders: [],
        policyVersion: 'pp-v2',
        enabled: true,
      })
      .expect(403);

    // Rejects tenantId injection (strictObject) and invalid UUID/slug -> 400
    await request(app)
      .put(`/v1/admin/provider-policies/${APP_A}`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({
        tenantId: TENANT_B,
        allowedProviders: ['groq'],
        allowedFallbackProviders: [],
        policyVersion: 'pp-v2',
        enabled: true,
      })
      .expect(400);
    await request(app)
      .put(`/v1/admin/applications/${APP_A}/purposes`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({ allowedPurposes: ['INVALID SLUG!'] })
      .expect(400);

    // Cross-tenant applicationId -> 404 (no leak)
    await request(app)
      .get(`/v1/admin/provider-policies/${APP_B}`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .expect(404);
    await request(app)
      .put(`/v1/admin/provider-policies/${APP_B}`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({
        allowedProviders: ['groq'],
        allowedFallbackProviders: [],
        policyVersion: 'pp-v2',
        enabled: true,
      })
      .expect(404);
    await request(app)
      .put(`/v1/admin/applications/${APP_B}/purposes`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({ allowedPurposes: ['kyc_support'] })
      .expect(404);

    // Same-tenant provider policy upsert succeeds & deduplicates
    const putPolicy = await request(app)
      .put(`/v1/admin/provider-policies/${APP_A}`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({
        allowedProviders: ['groq', 'gemini', 'groq'],
        allowedFallbackProviders: ['gemini'],
        policyVersion: 'pp-v2',
        enabled: true,
      })
      .expect(200);
    expect(putPolicy.body).toMatchObject({
      tenantId: TENANT_A,
      applicationId: APP_A,
      allowedProviders: ['groq', 'gemini'],
      allowedFallbackProviders: ['gemini'],
      policyVersion: 'pp-v2',
      enabled: true,
    });

    // Same-tenant allowed_purposes update succeeds & clears auth cache immediately
    const putPurposes = await request(app)
      .put(`/v1/admin/applications/${APP_A}/purposes`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({ allowedPurposes: ['kyc_support', 'billing_review', 'kyc_support'] })
      .expect(200);
    expect(putPurposes.body).toMatchObject({
      tenantId: TENANT_A,
      applicationId: APP_A,
      allowedPurposes: ['kyc_support', 'billing_review'],
    });
    expect(clearSpy).toHaveBeenCalledTimes(1);

    const getPurposes = await request(app)
      .get(`/v1/admin/applications/${APP_A}/purposes`)
      .set('Authorization', `Bearer ${readKey.plaintextKey}`)
      .expect(200);
    expect(getPurposes.body.allowedPurposes).toEqual(['kyc_support', 'billing_review']);

    // Both mutations appended privacy-safe Ledger events
    const ledgerEvents = await ledger.listAllEvents(TENANT_A);
    expect(ledgerEvents.map((e) => e.eventType)).toEqual([
      'governance.provider_policy_updated',
      'governance.application_purposes_updated',
    ]);

    // Without adminRepository wired, PUT routes fail closed 503 (never downgrade to app_runtime)
    const readOnlyApp = createApp({
      logger,
      auth: { repository: makeAuthRepo() },
      providerPolicies: govRepo,
      governance: { readRepository: govRepo },
      provider: createRecordingMockProvider(),
    });
    const res503Policy = await request(readOnlyApp)
      .put(`/v1/admin/provider-policies/${APP_A}`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({
        allowedProviders: ['groq'],
        allowedFallbackProviders: [],
        policyVersion: 'pp-v3',
        enabled: true,
      })
      .expect(503);
    expect(res503Policy.body.error.code).toBe('governance_admin_unavailable');
    const res503Purposes = await request(readOnlyApp)
      .put(`/v1/admin/applications/${APP_A}/purposes`)
      .set('Authorization', `Bearer ${adminKey.plaintextKey}`)
      .send({ allowedPurposes: ['kyc_support'] })
      .expect(503);
    expect(res503Purposes.body.error.code).toBe('governance_admin_unavailable');
  });

  it('wires Postgres-style consentRepository into Cortex using HMAC pseudonym and fails closed on outage', async () => {
    const rawPrincipal = 'customer-raw-id-42';
    const expectedHash = deriveDataPrincipalRef(TENANT_A, rawPrincipal, PRINCIPAL_SECRET);
    const seenInputs: Array<{ dataPrincipalRef: string | null; purpose: string | null }> = [];

    const backingRepo = createInMemoryConsentRepository([
      {
        tenantId: TENANT_A,
        subjectRef: expectedHash,
        purpose: 'kyc_support',
        status: 'granted',
      },
    ]);
    const spyConsentRepo: ConsentRepository = {
      lookupConsentSummary: (input) => {
        seenInputs.push({ dataPrincipalRef: input.dataPrincipalRef, purpose: input.purpose });
        return backingRepo.lookupConsentSummary(input);
      },
    };
    const mockProvider = createRecordingMockProvider();
    const policyRepo = createInMemoryGovernanceAdminRepository({
      applications: [
        { tenantId: TENANT_A, applicationId: APP_A, allowedPurposes: ['kyc_support'] },
      ],
      policies: [
        {
          tenantId: TENANT_A,
          applicationId: APP_A,
          allowedProviders: [mockProvider.providerId],
          allowedFallbackProviders: [],
          policyVersion: 'pp-c1',
          enabled: true,
        },
      ],
    });

    const app = createApp({
      logger,
      auth: { repository: makeAuthRepo() },
      providerPolicies: policyRepo,
      consentRepository: spyConsentRepo,
      principalRefSecret: PRINCIPAL_SECRET,
      cortex: { adapter: createDeterministicCortexAdapter() },
      provider: mockProvider,
    });

    // Invalid-checksum cued PAN routes to agentic_analysis (non-BLOCK) -> live consent lookup runs with pseudonym!
    await request(app)
      .post('/v1/chat/completions')
      .set('Authorization', `Bearer ${chatKey.plaintextKey}`)
      .send({
        model: 'synthetic-model-v1',
        messages: [{ role: 'user', content: 'Please verify PAN ABCZE1234F for me.' }],
        metadata: { purpose: 'kyc_support', dataPrincipalRef: rawPrincipal },
      })
      .expect(200);

    expect(seenInputs.length).toBeGreaterThanOrEqual(1);
    expect(seenInputs[0]).toEqual({ dataPrincipalRef: expectedHash, purpose: 'kyc_support' });
    expect(JSON.stringify(seenInputs)).not.toContain(rawPrincipal);

    // Consent DB outage fails closed to 202 REQUIRE_HUMAN_APPROVAL with zero provider calls!
    const failingConsentRepo: ConsentRepository = {
      lookupConsentSummary: () => Promise.reject(new Error('consent_db_down')),
    };
    const mock2 = createRecordingMockProvider();
    const outageApp = createApp({
      logger,
      auth: { repository: makeAuthRepo() },
      providerPolicies: policyRepo,
      consentRepository: failingConsentRepo,
      principalRefSecret: PRINCIPAL_SECRET,
      cortex: { adapter: createDeterministicCortexAdapter() },
      provider: mock2,
    });

    const resOutage = await request(outageApp)
      .post('/v1/chat/completions')
      .set('Authorization', `Bearer ${chatKey.plaintextKey}`)
      .send({
        model: 'synthetic-model-v1',
        messages: [{ role: 'user', content: 'Please verify PAN ABCZE1234F for me.' }],
        metadata: { purpose: 'kyc_support', dataPrincipalRef: rawPrincipal },
      })
      .expect(202);
    expect(resOutage.body.ruleIds).toContain('VAJRA-P4-CONSENT-FAILCLOSED-001');
    expect(mock2.getCallCount()).toBe(0);
  });
});
