import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  CortexAdapterError,
  createFailoverCortexAdapter,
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

describe('Launch safeguards', () => {
  const state = makeState();
  const base = createDeterministicCortexAdapter();
  function evaluate(
    adapter: CortexModelAdapter,
    budget: Parameters<typeof runCortexEvaluation>[0]['budget'] = {},
  ) {
    return runCortexEvaluation({ state, adapter, toolGateway: makeGateway(state), budget });
  }
  it('reserves repairs before dispatch and includes malformed output in usage', async () => {
    let calls = 0;
    const result = await evaluate(
      {
        ...base,
        runClassifier: () => {
          calls++;
          return Promise.resolve({ tokensUsed: 7, output: null });
        },
      },
      { maxModelCalls: 3, maxRetries: 1 },
    );
    expect(calls).toBe(1);
    expect(result).toMatchObject({
      modelCallsUsed: 3,
      tokensUsed: 183,
      failureReason: 'budget_exceeded',
      retriesUsed: 0,
    });
  });
  it('charges the repair and stops before the fifth call', async () => {
    let calls = 0;
    const result = await evaluate(
      {
        ...base,
        runClassifier: (ctx) =>
          ++calls === 1
            ? Promise.resolve({ tokensUsed: 7, output: null })
            : base.runClassifier(ctx),
      },
      { maxModelCalls: 4, maxRetries: 1 },
    );
    expect(result).toMatchObject({
      modelCallsUsed: 4,
      tokensUsed: 247,
      failureReason: 'budget_exceeded',
      retriesUsed: 1,
      remediation: null,
    });
  });
  it('does not allow failover to bypass the shared call limit', async () => {
    let fallbacks = 0;
    const adapter = createFailoverCortexAdapter({
      adapters: [
        {
          id: 'a',
          adapter: {
            ...base,
            runClassifier: () =>
              Promise.reject(
                new CortexAdapterError(
                  'execution_failure',
                  'provider_network_error',
                  'offline',
                  true,
                ),
              ),
          },
        },
        {
          id: 'b',
          adapter: {
            ...base,
            runClassifier: (ctx) => {
              fallbacks++;
              return base.runClassifier(ctx);
            },
          },
        },
      ],
    });
    expect(await evaluate(adapter, { maxModelCalls: 3, maxRetries: 0 })).toMatchObject({
      failureReason: 'budget_exceeded',
      modelCallsUsed: 3,
    });
    expect(fallbacks).toBe(0);
  });
  it('stops at zero cost, and fails closed on missing pricing', async () => {
    expect(await evaluate(base, { maxCostUsd: 0 })).toMatchObject({
      failureReason: 'budget_exceeded',
      modelCallsUsed: 0,
    });
    expect(await evaluate(base, { maxCostUsd: 1 })).toMatchObject({
      failureReason: 'budget_exceeded',
      remediation: null,
      costUsd: null,
    });
  });
  it('stops before remediation at the exact cost threshold', async () => {
    const result = await evaluate(
      {
        ...base,
        runClassifier: async (ctx) => ({ ...(await base.runClassifier(ctx)), costUsd: 0.01 }),
        runRiskAssessor: async (ctx) => ({ ...(await base.runRiskAssessor(ctx)), costUsd: 0.01 }),
        runPolicyAnalyst: async (ctx) => ({ ...(await base.runPolicyAnalyst(ctx)), costUsd: 0.01 }),
      },
      { maxCostUsd: 0.03 },
    );
    expect(result).toMatchObject({
      failureReason: 'budget_exceeded',
      modelCallsUsed: 3,
      remediation: null,
      costUsd: 0.03,
    });
  });
  it.each(['runClassifier', 'runRemediation'] as const)(
    'keeps a validated BLOCK when %s fails',
    async (method) => {
      const result = await evaluate(
        {
          ...base,
          runRiskAssessor: () =>
            Promise.resolve({
              tokensUsed: 10,
              output: {
                agentId: 'risk_assessor',
                riskLevel: 'critical',
                riskScore: 1,
                riskFactors: ['secret'],
                recommendedDecision: 'BLOCK',
              },
            }),
          [method]: () => Promise.reject(new Error('Unavailable')),
        },
        { maxRetries: 0 },
      );
      expect(result).toMatchObject({
        failedClosed: true,
        finalDecision: 'BLOCK',
        failureReason: 'adapter_error',
      });
    },
  );
});

it('suppresses new attempts until the last throttled provider recovers', async () => {
  const state = makeState();
  let calls = 0;
  const adapter = createFailoverCortexAdapter({
    adapters: [
      {
        id: 'p',
        adapter: {
          ...createDeterministicCortexAdapter(),
          runClassifier: () => {
            calls++;
            return Promise.reject(
              new CortexAdapterError('recoverable_model', 'provider_http_429', 'slow down', true),
            );
          },
        },
      },
    ],
  });
  const ctx = { state, toolGateway: makeGateway(state) };
  await expect(adapter.runClassifier(ctx)).rejects.toMatchObject({ safeCode: 'provider_http_429' });
  await expect(adapter.runClassifier(ctx)).rejects.toMatchObject({
    safeCode: 'providers_cooling_down',
  });
  expect(calls).toBe(1);
});

it('fails closed when an agent returns valid output after a policy lookup outage', async () => {
  const state = makeState();
  const toolGateway = createCortexToolGateway({
    tenantId: state.tenantId,
    jurisdiction: state.jurisdiction,
    dataPrincipalRef: null,
    registeredPurpose: state.registeredPurpose,
    policyVersion: state.policyVersion,
    activeRuleIds: state.baseRuleIds,
    maxToolCalls: 4,
    handlers: {
      searchLexicon: () => Promise.reject(new Error('unavailable')),
      lookupConsent: () => Promise.resolve(state.consentSummary),
    },
  });
  expect(
    await runCortexEvaluation({ state, adapter: createDeterministicCortexAdapter(), toolGateway }),
  ).toMatchObject({
    failedClosed: true,
    finalDecision: 'REQUIRE_HUMAN_APPROVAL',
    failureReason: 'adapter_error',
    remediation: null,
  });
});

it('blocks the combination of evasion and withdrawn consent before vendor dispatch', async () => {
  const state = {
    ...makeState(),
    obfuscationDetected: true,
    consentSummary: {
      hasActiveConsent: false,
      consentStatus: 'withdrawn' as const,
      purpose: 'kyc_support',
      source: 'structured_db' as const,
      consentRequiredForPurpose: true,
    },
  };
  const result = await runCortexEvaluation({
    state,
    adapter: createDeterministicCortexAdapter(),
    toolGateway: makeGateway(state),
    enforceLocalFloor: true,
  });
  expect(result).toMatchObject({
    finalDecision: 'BLOCK',
    stepsUsed: 0,
    modelCallsUsed: 0,
    tokensUsed: 0,
    failedClosed: false,
  });
  const missing = {
    ...state,
    consentSummary: {
      ...state.consentSummary,
      consentStatus: 'missing' as const,
      consentRequiredForPurpose: false,
    },
  };
  expect(
    (
      await runCortexEvaluation({
        state: missing,
        adapter: createDeterministicCortexAdapter(),
        toolGateway: makeGateway(missing),
        enforceLocalFloor: true,
      })
    ).finalDecision,
  ).toBe('REQUIRE_HUMAN_APPROVAL');
});
it('rejects contradictory actions even with schema-valid remediation', async () => {
  const state = makeState();
  const adapter = {
    ...createDeterministicCortexAdapter(),
    runRemediation: () =>
      Promise.resolve({
        tokensUsed: 7,
        output: {
          agentId: 'remediation',
          recommendedDecision: 'ALLOW_REDACTED',
          requiresHumanApproval: false,
          proposedActions: ['allow_as_is'],
          rationaleCodes: [],
          ruleIds: [],
        },
      }),
  };
  expect(
    await runCortexEvaluation({ state, adapter, toolGateway: makeGateway(state) }),
  ).toMatchObject({
    failedClosed: true,
    failureReason: 'invalid_agent_output',
    finalDecision: 'REQUIRE_HUMAN_APPROVAL',
  });
});
it('rejects denied remediation tools even if the adapter conceals the denial', async () => {
  const state = makeState(),
    base = createDeterministicCortexAdapter();
  const result = await runCortexEvaluation({
    state,
    adapter: {
      ...base,
      runRemediation: async (ctx) => {
        await ctx.toolGateway.invoke('remediation', 'consent_lookup', {});
        return base.runRemediation(ctx);
      },
    },
    toolGateway: makeGateway(state),
  });
  expect(result).toMatchObject({
    failureReason: 'security_boundary_violation',
    finalDecision: 'BLOCK',
  });
});
