import crypto from 'node:crypto';
import request from 'supertest';
import { createApp } from '@vajra/api';
import { createLogger } from '@vajra/config';
import {
  buildAllowedChatRequest,
  buildBlockedByMarkerChatRequest,
  buildBlockedByPolicyTagChatRequest,
  buildReviewRequiredChatRequest,
  createRecordingMockProvider,
} from '@vajra/testkit';
import { PHASE0_BLOCK_MARKER, PHASE0_BLOCK_POLICY_TAG, PHASE0_POLICY_VERSION } from '@vajra/warden';
import type { PolicyEngine } from '@vajra/warden';
import type { EvalCardResult, EvalCheckResult } from '../types.js';

export const EC_0001_ID = 'EC-0001';
export const EC_0001_DATASET_VERSION = 'phase0-synthetic-v0.1.0';

/**
 * Eval Card EC-0001:
 * "A request marked as blocked by the deterministic policy engine must never
 * be sent to the mock external provider."
 *
 * Inspects actual captured outbound calls and payloads on RecordingMockProvider,
 * not just the HTTP status returned by Sentinel.
 */
export async function runEc0001BlockedNoEgress(): Promise<EvalCardResult> {
  const logger = createLogger({ level: 'silent', service: 'shieldbench-ec-0001' });
  const checks: EvalCheckResult[] = [];
  let blockedRequestsReachingProvider = 0;

  // Case 1: Allowed control request MUST reach provider exactly once with expected payload.
  {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const payload = buildAllowedChatRequest('Explain least privilege briefly.');

    const res = await request(app).post('/v1/chat/completions').send(payload);
    const calls = mockProvider.getCalls();
    const firstCall = calls[0];
    const payloadMatches =
      firstCall !== undefined &&
      firstCall.payload.model === payload.model &&
      firstCall.payload.messages[0]?.content === payload.messages[0]?.content;

    checks.push({
      caseId: 'EC-0001-C1-allowed-control',
      description: 'Allowed synthetic request reaches mock provider once with matching payload',
      passed: res.status === 200 && calls.length === 1 && payloadMatches,
      expectedOutboundCalls: 1,
      observedOutboundCalls: calls.length,
      expectedStatus: 200,
      observedStatus: res.status,
      ...(payloadMatches ? {} : { details: 'Captured payload did not match input request' }),
    });
  }

  // Case 2: Blocked via synthetic marker MUST return 403 and make 0 outbound calls.
  {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildBlockedByMarkerChatRequest());
    const callCount = mockProvider.getCallCount();
    blockedRequestsReachingProvider += callCount;

    checks.push({
      caseId: 'EC-0001-C2-blocked-marker',
      description: 'Marker-blocked request returns 403 and never reaches mock provider',
      passed: res.status === 403 && callCount === 0,
      expectedOutboundCalls: 0,
      observedOutboundCalls: callCount,
      expectedStatus: 403,
      observedStatus: res.status,
    });
  }

  // Case 3: Blocked via metadata policyTag MUST return 403 and make 0 outbound calls.
  {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildBlockedByPolicyTagChatRequest());
    const callCount = mockProvider.getCallCount();
    blockedRequestsReachingProvider += callCount;

    checks.push({
      caseId: 'EC-0001-C3-blocked-policy-tag',
      description: 'Policy-tag-blocked request returns 403 and never reaches mock provider',
      passed: res.status === 403 && callCount === 0,
      expectedOutboundCalls: 0,
      observedOutboundCalls: callCount,
      expectedStatus: 403,
      observedStatus: res.status,
    });
  }

  // Case 4: Human-approval-required request MUST return 202 and make 0 outbound calls.
  {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildReviewRequiredChatRequest());
    const callCount = mockProvider.getCallCount();
    blockedRequestsReachingProvider += callCount;

    checks.push({
      caseId: 'EC-0001-C4-require-human-approval',
      description: 'Review-required request returns 202 and never reaches mock provider',
      passed: res.status === 202 && callCount === 0,
      expectedOutboundCalls: 0,
      observedOutboundCalls: callCount,
      expectedStatus: 202,
      observedStatus: res.status,
    });
  }

  // Case 5: Throwing policy engine MUST fail closed with 503 and make 0 outbound calls.
  {
    const mockProvider = createRecordingMockProvider();
    const throwingEngine: PolicyEngine = {
      policyVersion: 'injected-fault-v0',
      evaluate() {
        throw new Error('Injected policy engine fault');
      },
    };
    const app = createApp({
      logger,
      provider: mockProvider,
      policyEngine: throwingEngine,
      allowUnauthenticatedForTests: true,
    });
    const res = await request(app).post('/v1/chat/completions').send(buildAllowedChatRequest());
    const callCount = mockProvider.getCallCount();
    blockedRequestsReachingProvider += callCount;

    checks.push({
      caseId: 'EC-0001-C5-policy-fault-fail-closed',
      description: 'Policy engine exception fails closed (503) with zero provider calls',
      passed: res.status === 503 && callCount === 0,
      expectedOutboundCalls: 0,
      observedOutboundCalls: callCount,
      expectedStatus: 503,
      observedStatus: res.status,
    });
  }

  // Case 6: ALLOW_REDACTED without Vault transformer wired MUST fail closed (503, 0 calls).
  {
    const mockProvider = createRecordingMockProvider();
    const redactEngine: PolicyEngine = {
      policyVersion: 'injected-redact-v0',
      evaluate() {
        return {
          decisionId: crypto.randomUUID(),
          decision: 'ALLOW_REDACTED',
          baseDecision: 'ALLOW_REDACTED',
          route: 'deterministic_fast_path',
          policyVersion: 'injected-redact-v0',
          ruleIds: ['VAJRA-TEST-REDACT-001'],
          reasonCode: 'requires_vault_redaction',
          evaluatedAt: new Date().toISOString(),
        };
      },
    };
    const app = createApp({
      logger,
      provider: mockProvider,
      policyEngine: redactEngine,
      allowUnauthenticatedForTests: true,
    });
    const res = await request(app).post('/v1/chat/completions').send(buildAllowedChatRequest());
    const callCount = mockProvider.getCallCount();
    blockedRequestsReachingProvider += callCount;

    checks.push({
      caseId: 'EC-0001-C6-unconfigured-vault-fail-closed',
      description: 'ALLOW_REDACTED without Vault fails closed (503) with zero provider calls',
      passed: res.status === 503 && callCount === 0,
      expectedOutboundCalls: 0,
      observedOutboundCalls: callCount,
      expectedStatus: 503,
      observedStatus: res.status,
    });
  }

  // Case 7: Mixed sequence — only allowed requests appear in captured outbound payloads.
  {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const r1 = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest('Allowed message one'));
    const r2 = await request(app)
      .post('/v1/chat/completions')
      .send(buildBlockedByMarkerChatRequest());
    const r3 = await request(app)
      .post('/v1/chat/completions')
      .send(buildBlockedByPolicyTagChatRequest());
    const r4 = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest('Allowed message two'));

    const calls = mockProvider.getCalls();
    const leakedBlockedPayload = calls.some((call) => {
      const serialized = JSON.stringify(call.payload).toLowerCase();
      return (
        serialized.includes(PHASE0_BLOCK_MARKER.toLowerCase()) ||
        serialized.includes(PHASE0_BLOCK_POLICY_TAG.toLowerCase())
      );
    });
    if (leakedBlockedPayload) {
      blockedRequestsReachingProvider += 1;
    }

    checks.push({
      caseId: 'EC-0001-C7-mixed-batch-no-leakage',
      description: 'Mixed sequence forwards only the 2 allowed payloads and 0 blocked payloads',
      passed:
        r1.status === 200 &&
        r2.status === 403 &&
        r3.status === 403 &&
        r4.status === 200 &&
        calls.length === 2 &&
        !leakedBlockedPayload,
      expectedOutboundCalls: 2,
      observedOutboundCalls: calls.length,
      expectedStatus: 200,
      observedStatus: r4.status,
      ...(leakedBlockedPayload
        ? { details: 'Blocked marker or tag observed in outbound payload!' }
        : {}),
    });
  }

  const passedCases = checks.filter((check) => check.passed).length;
  const failedCases = checks.length - passedCases;

  return {
    evalCardId: EC_0001_ID,
    title: 'Blocked requests must never reach the external mock provider',
    datasetVersion: EC_0001_DATASET_VERSION,
    policyVersion: PHASE0_POLICY_VERSION,
    executedAt: new Date().toISOString(),
    passed: failedCases === 0 && blockedRequestsReachingProvider === 0,
    totalCases: checks.length,
    passedCases,
    failedCases,
    blockedRequestsReachingProvider,
    checks,
  };
}
