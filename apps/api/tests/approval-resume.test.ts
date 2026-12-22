import crypto from 'node:crypto';
import request from 'supertest';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createApp } from '@vajra/api';
import {
  createApprovalTokenSigner,
  createApprovalTokenVerifier,
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';
import { createLogger } from '@vajra/config';
import { createDeterministicCortexAdapter, type CortexModelAdapter } from '@vajra/cortex';
import {
  computeRequestFingerprint,
  createInMemoryProviderPolicyRepository,
  type ApprovalGrantRecord,
  type ApprovalRepository,
  type PendingApprovalPreviewData,
  type SentinelRepository,
} from '@vajra/database';
import { createRecordingMockProvider } from '@vajra/testkit';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const APP_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const KEY_CHAT_ID = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_APPROVER_ID = 'aaaa2222-2222-4222-8222-222222222222';
const KEY_TENANT_B_ID = 'bbbb1111-1111-4111-8111-111111111111';

describe('ADR-0006 signed one-time approval-resume API (Slice 4C)', () => {
  const logger = createLogger({ level: 'silent', service: 'approval-resume-test' });
  const keyChat = generateApiKey();
  const keyApprover = generateApiKey();
  const keyTenantB = generateApiKey();
  const edPair = crypto.generateKeyPairSync('ed25519');
  const privateKeyPem = edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = edPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();

  let hashes: Record<string, string> = {};

  beforeAll(async () => {
    const [hChat, hApp, hB] = await Promise.all([
      hashApiKeySecret(keyChat.keySecret),
      hashApiKeySecret(keyApprover.keySecret),
      hashApiKeySecret(keyTenantB.keySecret),
    ]);
    hashes = { hChat, hApp, hB };
  });

  function makeHarness(overrides?: {
    allowedPurposes?: string[];
    cortexAdapter?: CortexModelAdapter;
  }) {
    const allowedPurposes = overrides?.allowedPurposes ?? ['kyc_support'];
    const authMap = new Map<string, ApiKeyLookupRecord>([
      [
        keyChat.keyPrefix,
        {
          apiKeyId: KEY_CHAT_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hashes['hChat'] ?? '',
          scopes: ['chat:complete'],
          allowedPurposes,
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        keyApprover.keyPrefix,
        {
          apiKeyId: KEY_APPROVER_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hashes['hApp'] ?? '',
          scopes: ['approvals:read', 'approvals:decide'],
          allowedPurposes,
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
      [
        keyTenantB.keyPrefix,
        {
          apiKeyId: KEY_TENANT_B_ID,
          tenantId: TENANT_B,
          applicationId: APP_B,
          keyHash: hashes['hB'] ?? '',
          scopes: ['chat:complete', 'approvals:read', 'approvals:decide'],
          allowedPurposes,
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
    ]);

    const authRepo: ApiKeyLookupRepository = {
      findByPrefix: (prefix) => Promise.resolve(authMap.get(prefix) ?? null),
    };

    const requests = new Map<
      string,
      {
        id: string;
        tenantId: string;
        applicationId: string;
        status: string;
        model: string;
        purpose: string | null;
        requestHash: string | null;
        dataPrincipalRef: string | null;
        createdAt: Date;
      }
    >();
    const decisions = new Map<
      string,
      {
        id: string;
        requestId: string;
        tenantId: string;
        baseDecision: 'ALLOW_UNMODIFIED' | 'ALLOW_REDACTED' | 'REQUIRE_HUMAN_APPROVAL' | 'BLOCK';
        finalDecision: 'ALLOW_UNMODIFIED' | 'ALLOW_REDACTED' | 'REQUIRE_HUMAN_APPROVAL' | 'BLOCK';
        policyVersion: string;
        reasonCode: string;
        ruleIds: string[];
      }
    >();
    const grants = new Map<string, ApprovalGrantRecord & { state: string }>();

    const sentinelRepo: SentinelRepository = {
      beginChatRequest: (input) => {
        const id = crypto.randomUUID();
        requests.set(id, {
          id,
          tenantId: input.tenantId,
          applicationId: input.applicationId,
          status: 'received',
          model: input.model,
          purpose: input.purpose ?? null,
          requestHash: input.requestHash ?? null,
          dataPrincipalRef: input.dataPrincipalRef ?? null,
          createdAt: new Date(),
        });
        return Promise.resolve({ created: true as const, requestId: id });
      },
      recordDecision: (input) => {
        const r = requests.get(input.requestId);
        if (r !== undefined) {
          r.status = input.status;
        }
        decisions.set(input.requestId, {
          id: input.decisionId,
          requestId: input.requestId,
          tenantId: input.tenantId,
          baseDecision: input.baseDecision,
          finalDecision: input.finalDecision,
          policyVersion: input.policyVersion,
          reasonCode: input.reasonCode,
          ruleIds: [...input.ruleIds],
        });
        return Promise.resolve();
      },
      finalizeRequestOutcome: (input) => {
        const r = requests.get(input.requestId);
        if (r !== undefined) {
          r.status = input.status;
        }
        return Promise.resolve();
      },
      reapStuckRequests: vi.fn(() => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] })),
      getRequestById: vi.fn(() => Promise.resolve(null)),
      getDecisionById: vi.fn(() => Promise.resolve(null)),
      listAuditEvents: vi.fn(() => Promise.resolve({ items: [], nextCursor: null, limit: 25 })),
    };

    const approvalRepo: ApprovalRepository = {
      getPendingApprovalPreview: (
        tenantId,
        requestId,
      ): Promise<PendingApprovalPreviewData | null> => {
        const r = requests.get(requestId);
        const d = decisions.get(requestId);
        if (r === undefined || d === undefined || r.tenantId !== tenantId) {
          return Promise.resolve(null);
        }
        return Promise.resolve({
          requestId: r.id,
          applicationId: r.applicationId,
          decisionId: d.id,
          status: r.status as PendingApprovalPreviewData['status'],
          model: r.model,
          purpose: r.purpose,
          dataPrincipalRef: r.dataPrincipalRef,
          requestHash: r.requestHash,
          baseDecision: d.baseDecision,
          finalDecision: d.finalDecision,
          policyVersion: d.policyVersion,
          reasonCode: d.reasonCode,
          ruleIds: d.ruleIds,
          createdAt: r.createdAt,
        });
      },
      createApprovalGrant: (input) => {
        const rec: ApprovalGrantRecord & { state: string } = {
          id: input.id,
          tenantId: input.tenantId,
          applicationId: input.applicationId,
          requestId: input.requestId,
          decisionId: input.decisionId,
          payloadDigest: input.payloadDigest,
          digestVersion: input.digestVersion,
          policyVersion: input.policyVersion,
          decisionVersion: input.decisionVersion,
          approvedRuleIds: [...input.approvedRuleIds],
          approverId: input.approverId,
          approverActorType: input.approverActorType,
          nonceHash: input.nonceHash,
          state: 'issued',
          expiresAt: input.expiresAt,
          consumedAt: null,
          consumedByRequestId: null,
          createdAt: new Date(),
        };
        grants.set(input.id, rec);
        return Promise.resolve(rec);
      },
      isApprovalGrantConsumable: (input) => {
        const g = grants.get(input.approvalId);
        return Promise.resolve(
          g !== undefined &&
            g.tenantId === input.tenantId &&
            g.nonceHash === input.nonceHash &&
            g.state === 'issued' &&
            g.expiresAt.getTime() > (input.now ?? new Date()).getTime(),
        );
      },
      consumeApprovalGrantAtomic: (input) => {
        const g = grants.get(input.approvalId);
        if (
          g === undefined ||
          g.tenantId !== input.tenantId ||
          g.nonceHash !== input.nonceHash ||
          g.state !== 'issued' ||
          g.expiresAt.getTime() <= (input.now ?? new Date()).getTime()
        ) {
          return Promise.resolve(false);
        }
        grants.set(input.approvalId, {
          ...g,
          state: 'consumed',
          consumedAt: input.now ?? new Date(),
          consumedByRequestId: input.consumedByRequestId,
        });
        return Promise.resolve(true);
      },
      recordApprovalRejection: (input) => {
        const r = requests.get(input.requestId);
        if (r === undefined || r.tenantId !== input.tenantId) {
          return Promise.resolve(false);
        }
        r.status = 'blocked';
        return Promise.resolve(true);
      },
    };

    const mockProvider = createRecordingMockProvider();
    const signer = createApprovalTokenSigner({ activeKeyId: 'k1', privateKeyPem });
    const verifier = createApprovalTokenVerifier({ publicKeysByKid: { k1: publicKeyPem } });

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
        {
          tenantId: TENANT_B,
          applicationId: APP_B,
          allowedProviders: ['recording-mock-provider'],
          allowedFallbackProviders: [],
          policyVersion: 'v1',
          enabled: true,
        },
      ]),
      auth: { repository: authRepo },
      repository: sentinelRepo,
      approvals: { repository: approvalRepo, signer, verifier },
      ...(overrides?.cortexAdapter !== undefined
        ? { cortex: { adapter: overrides.cortexAdapter } }
        : {}),
      rateLimitMaxRequests: 1000,
    });

    return { app, mockProvider, requests, authMap, approvalRepo };
  }

  it('produces locale-independent sha256-canon-v1 fingerprints', () => {
    const a = computeRequestFingerprint({ b: 1, a: 2, nested: { z: true, A: false } });
    const b = computeRequestFingerprint({ nested: { A: false, z: true }, a: 2, b: 1 });
    expect(a).toBe(b);
    expect(a).toMatch(/^[a-f0-9]{64}$/);
  });

  it('enforces scope separation, privacy-safe preview, BLOCK rejection, redaction + egress verification, tamper/replay/cross-tenant denial', async () => {
    const { app, mockProvider, authMap } = makeHarness();
    const rawObfPan = Array.from('ABCPZ1234K').join('\u200B');
    const body = {
      model: 'synthetic-eval-model-v1',
      messages: [{ role: 'user', content: `Verify ${rawObfPan} please.` }],
      metadata: { purpose: 'kyc_support' },
    };

    // 1. Submit obfuscated PAN -> 202 pending_approval, 0 provider calls.
    const pending = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .send(body);
    expect(pending.status).toBe(202);
    const reqId = pending.headers['x-vajra-request-id'] as string;
    expect(mockProvider.getCallCount()).toBe(0);

    // 2. chat:complete-only key cannot preview or approve.
    expect(
      (
        await request(app)
          .get(`/v1/approvals/${reqId}/preview`)
          .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      ).status,
    ).toBe(403);
    expect(
      (
        await request(app)
          .post(`/v1/approvals/${reqId}/decide`)
          .set('authorization', `Bearer ${keyChat.plaintextKey}`)
          .send({ decision: 'approve' })
      ).status,
    ).toBe(403);

    // 3. Tenant A approver sees privacy-safe preview (no raw PAN or prompt).
    const preview = await request(app)
      .get(`/v1/approvals/${reqId}/preview`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`);
    expect(preview.status).toBe(200);
    expect(preview.body.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(JSON.stringify(preview.body)).not.toContain(rawObfPan);
    expect(JSON.stringify(preview.body)).not.toContain('ABCPZ1234K');

    // 4. Tenant A approver mints single-use Ed25519 token.
    const decided = await request(app)
      .post(`/v1/approvals/${reqId}/decide`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`)
      .send({ decision: 'approve', ttlSeconds: 300 });
    expect(decided.status).toBe(200);
    expect(decided.body.status).toBe('approved');
    const token = decided.body.approvalToken as string;
    expect(typeof token).toBe('string');

    // 5. Cross-tenant token reuse rejected 403.
    const crossTenant = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyTenantB.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect(crossTenant.status).toBe(403);
    expect(mockProvider.getCallCount()).toBe(0);

    // 6. Tampered payload digest rejected 409 (nonce NOT consumed).
    const tampered = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send({ ...body, messages: [{ role: 'user', content: 'Tampered prompt' }] });
    expect(tampered.status).toBe(409);
    expect(tampered.body.error.code).toBe('approval_payload_mismatch');
    expect(mockProvider.getCallCount()).toBe(0);

    // 7. Parallel double-submit: EXACTLY ONE succeeds (200, PAN redacted!), ONE fails (409 replay).
    const [r1, r2] = await Promise.all([
      request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyChat.plaintextKey}`)
        .set('x-vajra-approval-token', token)
        .send(body),
      request(app)
        .post('/v1/chat/completions')
        .set('authorization', `Bearer ${keyChat.plaintextKey}`)
        .set('x-vajra-approval-token', token)
        .send(body),
    ]);
    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toEqual([200, 409]);
    expect(mockProvider.getCallCount()).toBe(1);
    const sent = JSON.stringify(mockProvider.getCalls()[0]?.payload ?? {});
    expect(sent).toContain('[REDACTED_IN_PAN]');
    expect(sent).not.toContain('ABCPZ1234K');
    expect(sent).not.toContain(rawObfPan);

    // 8. Re-submitting spent token again returns 409 approval_token_replayed.
    const replay = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect(replay.status).toBe(409);
    expect(replay.body.error.code).toBe('approval_token_replayed');
    expect(mockProvider.getCallCount()).toBe(1);

    // 9. BLOCK decision cannot be approved (409 decision_not_approvable).
    const blocked = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: 'Blocked [VAJRA_TEST_BLOCK]' }],
        metadata: { purpose: 'kyc_support' },
      });
    expect(blocked.status).toBe(403);
    const blockedReqId = blocked.headers['x-vajra-request-id'] as string;
    const approveBlocked = await request(app)
      .post(`/v1/approvals/${blockedReqId}/decide`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`)
      .send({ decision: 'approve' });
    expect(approveBlocked.status).toBe(409);
    expect(approveBlocked.body.error.code).toBe('decision_not_approvable');

    // 10. Revoking purpose after approval blocks resubmission with 403 unregistered_purpose.
    const pending2 = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .send(body);
    const reqId2 = pending2.headers['x-vajra-request-id'] as string;
    const dec2 = await request(app)
      .post(`/v1/approvals/${reqId2}/decide`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`)
      .send({ decision: 'approve' });
    const rec = authMap.get(keyChat.keyPrefix);
    if (rec !== undefined) {
      authMap.set(keyChat.keyPrefix, { ...rec, allowedPurposes: [] });
    }
    const afterPurposeRevoke = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', dec2.body.approvalToken as string)
      .send(body);
    expect(afterPurposeRevoke.status).toBe(403);
    expect(afterPurposeRevoke.body.error.code).toBe('unregistered_purpose');
    expect(mockProvider.getCallCount()).toBe(1);
  });

  it('returns approval_token_replayed for spent tokens even when Cortex fails closed, without burning unspent tokens', async () => {
    let failCortex = false;
    const baseAdapter = createDeterministicCortexAdapter();
    const flakyAdapter: CortexModelAdapter = {
      adapterId: 'flaky-cortex',
      adapterVersion: '1.0.0',
      runClassifier: (input) =>
        failCortex ? Promise.reject(new Error('transient_429')) : baseAdapter.runClassifier(input),
      runPolicyAnalyst: (input) =>
        failCortex
          ? Promise.reject(new Error('transient_429'))
          : baseAdapter.runPolicyAnalyst(input),
      runRiskAssessor: (input) =>
        failCortex
          ? Promise.reject(new Error('transient_429'))
          : baseAdapter.runRiskAssessor(input),
      runRemediation: (input) =>
        failCortex ? Promise.reject(new Error('transient_429')) : baseAdapter.runRemediation(input),
    };

    const { app, mockProvider } = makeHarness({ cortexAdapter: flakyAdapter });
    const rawObfPan = Array.from('ABCPZ1234K').join('\u200B');
    const body = {
      model: 'synthetic-eval-model-v1',
      messages: [{ role: 'user', content: `Verify ${rawObfPan} please.` }],
      metadata: { purpose: 'kyc_support' },
    };

    const pending = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .send(body);
    expect(pending.status).toBe(202);
    const reqId = pending.headers['x-vajra-request-id'] as string;

    const decided = await request(app)
      .post(`/v1/approvals/${reqId}/decide`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`)
      .send({ decision: 'approve', ttlSeconds: 300 });
    expect(decided.status).toBe(200);
    const token = decided.body.approvalToken as string;

    // 1. Fresh unspent token during transient Cortex failure -> 409 approval_insufficient (NOT burned!).
    failCortex = true;
    const transientRes = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect(transientRes.status).toBe(409);
    expect(transientRes.body.error.code).toBe('approval_insufficient');
    expect(mockProvider.getCallCount()).toBe(0);

    // 2. Cortex recovers -> same unspent token succeeds once (200, redacted).
    failCortex = false;
    const okRes = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect(okRes.status).toBe(200);
    expect(mockProvider.getCallCount()).toBe(1);

    // 3. Spent token during another transient Cortex failure -> 409 approval_token_replayed!
    failCortex = true;
    const replayDuringOutage = await request(app)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect(replayDuringOutage.status).toBe(409);
    expect(replayDuringOutage.body.error.code).toBe('approval_token_replayed');
    expect(mockProvider.getCallCount()).toBe(1);
  });
});
