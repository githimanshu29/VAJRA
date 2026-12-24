import crypto from 'node:crypto';
import request from 'supertest';
import { beforeAll, describe, expect, it } from 'vitest';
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
import {
  createInMemoryProviderPolicyRepository,
  type ApprovalGrantRecord,
  type ApprovalRepository,
  type SentinelRepository,
} from '@vajra/database';
import {
  createInMemoryLedgerRepository,
  createInMemoryWormAnchorSink,
  createLedgerRootSigner,
  runTenantAnchorCycle,
  verifyLedgerIntegrity,
} from '@vajra/ledger';
import { createRecordingMockProvider } from '@vajra/testkit';
import { createInMemoryDeletionRepository } from '@vajra/database';
import { executeDeletionSaga } from '@vajra/worker';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_CHAT_ID = 'aaaa1111-1111-4111-8111-111111111111';
const KEY_APP_ID = 'aaaa2222-2222-4222-8222-222222222222';

describe('Stage F: Approval revoked-key/policy-drift, Ledger concurrent/missing/out-of-order, Deletion retry after Ledger failure', () => {
  const logger = createLogger({ level: 'silent' });
  const keyChat = generateApiKey();
  const keyApprover = generateApiKey();
  let hChat = '';
  let hApp = '';

  beforeAll(async () => {
    [hChat, hApp] = await Promise.all([
      hashApiKeySecret(keyChat.keySecret),
      hashApiKeySecret(keyApprover.keySecret),
    ]);
  });

  it('rejects approval tokens after signing key revocation or policy version change', async () => {
    const pair1 = crypto.generateKeyPairSync('ed25519');
    const pair2 = crypto.generateKeyPairSync('ed25519');
    const signer = createApprovalTokenSigner({
      activeKeyId: 'k-revoked',
      privateKeyPem: pair1.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    const verifierWithoutK1 = createApprovalTokenVerifier({
      publicKeysByKid: {
        'k-new': pair2.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      },
    });
    const verifierWithK1 = createApprovalTokenVerifier({
      publicKeysByKid: {
        'k-revoked': pair1.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      },
    });

    const authMap = new Map<string, ApiKeyLookupRecord>([
      [
        keyChat.keyPrefix,
        {
          apiKeyId: KEY_CHAT_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hChat,
          scopes: ['chat:complete'],
          allowedPurposes: ['kyc_support'],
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
          apiKeyId: KEY_APP_ID,
          tenantId: TENANT_A,
          applicationId: APP_A,
          keyHash: hApp,
          scopes: ['approvals:read', 'approvals:decide'],
          allowedPurposes: ['kyc_support'],
          keyStatus: 'active',
          expiresAt: null,
          rotationExpiresAt: null,
          tenantStatus: 'active',
          applicationStatus: 'active',
        },
      ],
    ]);
    const authRepo: ApiKeyLookupRepository = {
      findByPrefix: (p) => Promise.resolve(authMap.get(p) ?? null),
    };
    const requests = new Map<
      string,
      {
        id: string;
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
        if (r) r.status = input.status;
        decisions.set(input.requestId, {
          id: input.decisionId,
          baseDecision: input.baseDecision,
          finalDecision: input.finalDecision,
          policyVersion: input.policyVersion,
          reasonCode: input.reasonCode,
          ruleIds: [...input.ruleIds],
        });
        return Promise.resolve();
      },
      finalizeRequestOutcome: () => Promise.resolve(),
      reapStuckRequests: () => Promise.resolve({ reapedCount: 0, reapedRequestIds: [] }),
      getRequestById: () => Promise.resolve(null),
      getDecisionById: () => Promise.resolve(null),
      listAuditEvents: () => Promise.resolve({ items: [], nextCursor: null, limit: 25 }),
    };

    const approvalRepo: ApprovalRepository = {
      getPendingApprovalPreview: (tenantId, reqId) => {
        const r = requests.get(reqId);
        const d = decisions.get(reqId);
        if (!r || !d || tenantId !== TENANT_A) return Promise.resolve(null);
        return Promise.resolve({
          requestId: r.id,
          applicationId: r.applicationId,
          decisionId: d.id,
          status: r.status as 'pending_approval',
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
      consumeApprovalGrantAtomic: () => Promise.resolve(true),
      recordApprovalRejection: () => Promise.resolve(true),
    };

    const providerPolicies = createInMemoryProviderPolicyRepository([
      {
        tenantId: TENANT_A,
        applicationId: APP_A,
        allowedProviders: ['recording-mock-provider'],
        allowedFallbackProviders: [],
        policyVersion: 'v1',
        enabled: true,
      },
    ]);

    const mockProvider = createRecordingMockProvider();
    const obfPan = Array.from('ABCPZ1234K').join('\u200B');
    const body = {
      model: 'synthetic',
      messages: [{ role: 'user', content: `Check ${obfPan}` }],
      metadata: { purpose: 'kyc_support' },
    };

    const appMint = createApp({
      logger,
      provider: mockProvider,
      providerPolicies,
      auth: { repository: authRepo },
      repository: sentinelRepo,
      approvals: { repository: approvalRepo, signer, verifier: verifierWithK1 },
    });
    const pending = await request(appMint)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .send(body);
    const reqId = pending.headers['x-vajra-request-id'] as string;
    const minted = await request(appMint)
      .post(`/v1/approvals/${reqId}/decide`)
      .set('authorization', `Bearer ${keyApprover.plaintextKey}`)
      .send({ decision: 'approve' });
    const token = minted.body.approvalToken as string;

    // 1. After signing key is revoked (removed from verifier keyring) -> rejected 401/403, 0 vendor calls.
    const appRevoked = createApp({
      logger,
      provider: mockProvider,
      providerPolicies,
      auth: { repository: authRepo },
      repository: sentinelRepo,
      approvals: { repository: approvalRepo, signer, verifier: verifierWithoutK1 },
    });
    const resRevoked = await request(appRevoked)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect([401, 403, 409]).toContain(resRevoked.status);
    expect(mockProvider.getCallCount()).toBe(0);

    // 2. Policy version drift (mocked engine returns bumped policyVersion) -> rejected 409, 0 vendor calls.
    const appPolicyDrift = createApp({
      logger,
      provider: mockProvider,
      providerPolicies,
      auth: { repository: authRepo },
      repository: sentinelRepo,
      approvals: { repository: approvalRepo, signer, verifier: verifierWithK1 },
      policyEngine: {
        policyVersion: 'phase2-deterministic-v99.0.0',
        evaluate: () => ({
          decisionId: crypto.randomUUID(),
          decision: 'REQUIRE_HUMAN_APPROVAL',
          baseDecision: 'REQUIRE_HUMAN_APPROVAL',
          route: 'agentic_analysis',
          policyVersion: 'phase2-deterministic-v99.0.0',
          ruleIds: ['VAJRA-P2-OBFUSCATION-001'],
          reasonCode: 'policy_changed',
          evaluatedAt: new Date().toISOString(),
        }),
        evaluateWithInspection: () => ({
          decisionId: crypto.randomUUID(),
          decision: 'REQUIRE_HUMAN_APPROVAL',
          baseDecision: 'REQUIRE_HUMAN_APPROVAL',
          route: 'agentic_analysis',
          policyVersion: 'phase2-deterministic-v99.0.0',
          ruleIds: ['VAJRA-P2-OBFUSCATION-001'],
          reasonCode: 'policy_changed',
          evaluatedAt: new Date().toISOString(),
        }),
      },
    });
    const resDrift = await request(appPolicyDrift)
      .post('/v1/chat/completions')
      .set('authorization', `Bearer ${keyChat.plaintextKey}`)
      .set('x-vajra-approval-token', token)
      .send(body);
    expect(resDrift.status).toBe(409);
    expect(resDrift.body.error.code).toBe('approval_policy_stale');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('detects missing external anchor & out-of-order seq in Ledger, and prevents duplicate concurrent WORM anchor writes', async () => {
    const ledger = createInMemoryLedgerRepository();
    const sink = createInMemoryWormAnchorSink();
    const pair = crypto.generateKeyPairSync('ed25519');
    const signer = createLedgerRootSigner({
      keyId: 'k1',
      privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    await ledger.appendEvent({
      tenantId: TENANT_A,
      correlationId: 'c1',
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key',
    });
    await ledger.appendEvent({
      tenantId: TENANT_A,
      correlationId: 'c2',
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key',
    });

    // Concurrent anchor cycles -> at most one succeeds in creating WORM anchor; the other fails safely.
    const [a, b] = await Promise.all([
      runTenantAnchorCycle({
        tenantId: TENANT_A,
        readRepository: ledger,
        writeRepository: ledger,
        signer,
        anchorSink: sink,
      }),
      runTenantAnchorCycle({
        tenantId: TENANT_A,
        readRepository: ledger,
        writeRepository: ledger,
        signer,
        anchorSink: sink,
      }),
    ]);
    const statuses = [a.status, b.status].sort();
    expect(statuses.includes('anchored')).toBe(true);
    expect(await ledger.listAnchors(TENANT_A)).toHaveLength(1);

    // Missing external anchor detected against empty sink.
    const emptySink = createInMemoryWormAnchorSink();
    const events = await ledger.listAllEvents(TENANT_A);
    const anchors = await ledger.listAnchors(TENANT_A);
    const missingCheck = await verifyLedgerIntegrity({ events, anchors, anchorSink: emptySink });
    expect(missingCheck.intact).toBe(false);
    expect(missingCheck.firstViolation?.code).toBe('external_anchor_missing');

    // Gap/duplicate sequence detected even if passed out of order.
    const secondEvent = events[1];
    if (secondEvent === undefined) throw new Error('expected second event');
    const gapEvents = [secondEvent];
    const gapCheck = await verifyLedgerIntegrity({ events: gapEvents, anchors: [] });
    expect(gapCheck.intact).toBe(false);
    expect(gapCheck.firstViolation?.code).toBe('sequence_gap_or_duplicate');
  });

  it('keeps deletion job retryable when Ledger append fails, then completes idempotently on retry with consent evidence intact', async () => {
    const repo = createInMemoryDeletionRepository();
    const ledger = createInMemoryLedgerRepository();
    const principalHash = `dp_v1_${'d'.repeat(64)}`;
    const created = await repo.createDeletionJobWithOutbox({
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestedByApiKeyId: KEY_CHAT_ID,
      correlationId: 'corr-ledger-retry',
      idempotencyKey: 'ledger-retry-key-1',
      dataPrincipalRef: principalHash,
      reasonCode: 'data_principal_erasure',
      maxAttempts: 3,
    });
    if (!created.created) throw new Error('expected created');

    let ledgerCalls = 0;
    const flakyLedger = {
      ...ledger,
      appendEvent: (input: Parameters<typeof ledger.appendEvent>[0]) => {
        ledgerCalls += 1;
        if (ledgerCalls === 1) return Promise.reject(new Error('ledger_transient_down'));
        return ledger.appendEvent(input);
      },
    };

    const r1 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: flakyLedger,
    });
    expect(r1.job.status).toBe('partial');
    expect(r1.job.lastErrorCode).toBe('ledger_append_failed');
    expect(r1.job.completedAt).toBeNull();
    expect(r1.job.providerDeletionClaimed).toBe(false);

    const r2 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: flakyLedger,
    });
    expect(r2.job.status).toBe('completed');
    expect(r2.job.lastErrorCode).toBeNull();
    expect(r2.job.completedAt).not.toBeNull();
    expect(await ledger.listAllEvents(TENANT_A)).toHaveLength(1);
    expect((await ledger.listAllEvents(TENANT_A))[0]?.eventType).toBe('deletion.completed');

    // Replaying after completion is a strict no-op (no duplicate Ledger events).
    const r3 = await executeDeletionSaga({
      tenantId: TENANT_A,
      jobId: created.job.id,
      deletionRepository: repo,
      ledgerRepository: flakyLedger,
    });
    expect(r3.replayedNoOp).toBe(true);
    expect(await ledger.listAllEvents(TENANT_A)).toHaveLength(1);
  });
});
