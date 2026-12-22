import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  CortexAdapterError,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';

function makeState() {
  return sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: REQ_A,
    request: {
      model: 'synthetic-model',
      messages: [{ role: 'user', content: 'Synthetic prompt' }],
      metadata: { purpose: 'kyc_support' },
    },
    dataPrincipalRef: null,
    inspections: [
      {
        engineVersion: '0.5.0',
        originalLength: 16,
        obfuscationDetected: false,
        findings: [
          {
            entityType: 'IN_PAN',
            start: 0,
            end: 10,
            confidence: 0.95,
            confidenceTier: 'confirmed',
            detectorId: 'vajra.regex.in_pan',
            detectorVersion: '0.5.0',
            validationStatus: 'valid',
            sensitivity: 'high',
            viewId: 'raw',
          },
        ],
      },
    ],
    decision: {
      decisionId: crypto.randomUUID(),
      decision: 'ALLOW_REDACTED',
      baseDecision: 'ALLOW_REDACTED',
      route: 'agentic_analysis',
      policyVersion: 'phase2-deterministic-v0.2.0',
      ruleIds: ['VAJRA-P2-REDACT-HIGH-001'],
      reasonCode: 'sensitive_pii_requires_redaction',
      evaluatedAt: '2026-12-22T00:00:00.000Z',
    },
  });
}

function makeGateway(state: ReturnType<typeof makeState>) {
  return createCortexToolGateway({
    tenantId: state.tenantId,
    jurisdiction: state.jurisdiction,
    dataPrincipalRef: state.dataPrincipalRef,
    registeredPurpose: state.registeredPurpose,
    policyVersion: state.policyVersion,
    activeRuleIds: state.baseRuleIds,
    maxToolCalls: 4,
    handlers: {
      searchLexicon: () => Promise.resolve([]),
      lookupConsent: () => Promise.resolve(state.consentSummary),
    },
  });
}

describe('Cortex coordinator branch coverage', () => {
  it('blocks immediately on security_boundary_violation in parallel branch (0 retries) and prioritizes it over adapter_error', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();
    let clsCalls = 0;
    const adapter: CortexModelAdapter = {
      ...base,
      runClassifier: () => {
        clsCalls += 1;
        return Promise.reject(
          new CortexAdapterError(
            'security_boundary',
            'cross_tenant_blocked',
            'Cross-tenant access denied.',
            false,
          ),
        );
      },
      runPolicyAnalyst: () => Promise.reject(new Error('secondary_err')),
    };
    const res = await runCortexEvaluation({
      state,
      adapter,
      toolGateway: makeGateway(state),
      budget: { maxRetries: 2 },
    });
    expect(clsCalls).toBe(1);
    expect(res.failedClosed).toBe(true);
    expect(res.failureReason).toBe('security_boundary_violation');
    expect(res.finalDecision).toBe('BLOCK');
  });

  it('fails closed on adapter_error when no security violation or timeout occurred', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();
    const adapter: CortexModelAdapter = {
      ...base,
      runRiskAssessor: () => Promise.reject(new Error('vendor_500')),
    };
    const res = await runCortexEvaluation({
      state,
      adapter,
      toolGateway: makeGateway(state),
      budget: { maxRetries: 0 },
    });
    expect(res.failedClosed).toBe(true);
    expect(res.failureReason).toBe('adapter_error');
    expect(res.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('fails closed when maxSteps < 3, maxModelCalls < 3, remediation step exhausted, or remediation overflows tokens', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();

    const rNoSteps = await runCortexEvaluation({
      state,
      adapter: base,
      toolGateway: makeGateway(state),
      budget: { maxSteps: 2 },
    });
    expect(rNoSteps.failureReason).toBe('budget_exceeded');
    expect(rNoSteps.stepsUsed).toBe(0);

    const rNoCalls = await runCortexEvaluation({
      state,
      adapter: base,
      toolGateway: makeGateway(state),
      budget: { maxModelCalls: 2 },
    });
    expect(rNoCalls.failureReason).toBe('budget_exceeded');

    const rPreRem = await runCortexEvaluation({
      state,
      adapter: base,
      toolGateway: makeGateway(state),
      budget: { maxSteps: 3 },
    });
    expect(rPreRem.failureReason).toBe('budget_exceeded');
    expect(rPreRem.stepsUsed).toBe(3);

    const rPreRemCalls = await runCortexEvaluation({
      state,
      adapter: base,
      toolGateway: makeGateway(state),
      budget: { maxModelCalls: 3 },
    });
    expect(rPreRemCalls.failureReason).toBe('budget_exceeded');

    const remFail: CortexModelAdapter = {
      ...base,
      runRemediation: () => Promise.reject(new Error('rem_500')),
    };
    const rRemFail = await runCortexEvaluation({
      state,
      adapter: remFail,
      toolGateway: makeGateway(state),
      budget: { maxRetries: 0 },
    });
    expect(rRemFail.failureReason).toBe('adapter_error');
    expect(rRemFail.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');

    const remOver: CortexModelAdapter = {
      ...base,
      runRemediation: async (inp) => ({
        ...(await base.runRemediation(inp)),
        tokensUsed: 9999,
      }),
    };
    const rRemOver = await runCortexEvaluation({
      state,
      adapter: remOver,
      toolGateway: makeGateway(state),
      budget: { maxTokens: 500, maxRetries: 0 },
    });
    expect(rRemOver.failureReason).toBe('budget_exceeded');
  });

  it('honors pre-aborted AbortSignal and tightens recommendation monotonically without relaxing baseDecision', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();
    const controller = new AbortController();
    controller.abort();
    const abortedRes = await runCortexEvaluation({
      state,
      adapter: base,
      toolGateway: makeGateway(state),
      signal: controller.signal,
    });
    expect(abortedRes.failedClosed).toBe(true);
    expect(abortedRes.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');

    const tightenAdapter: CortexModelAdapter = {
      ...base,
      runRemediation: () =>
        Promise.resolve({
          tokensUsed: 15,
          output: {
            agentId: 'remediation',
            recommendedDecision: 'REQUIRE_HUMAN_APPROVAL',
            proposedActions: ['request_human_review'],
            ruleIds: ['VAJRA-CUSTOM-1'],
            rationaleCodes: ['elevated_risk'],
            requiresHumanApproval: true,
          },
        }),
    };
    const rTight = await runCortexEvaluation({
      state,
      adapter: tightenAdapter,
      toolGateway: makeGateway(state),
    });
    expect(rTight.failedClosed).toBe(false);
    expect(rTight.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rTight.remediation?.recommendedDecision).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});
