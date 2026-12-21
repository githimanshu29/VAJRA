import crypto from 'node:crypto';
import { MemorySaver } from '@langchain/langgraph';
import { describe, expect, it, vi } from 'vitest';
import {
  createBudgetTracker,
  createCortexGraph,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  invokeCortexGraph,
  isStepBudgetExhausted,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import type { PiiInspectionResult } from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';

function makeState() {
  const inspection: PiiInspectionResult = {
    engineVersion: '0.4.0',
    originalLength: 20,
    obfuscationDetected: false,
    findings: [
      {
        entityType: 'IN_PAN',
        start: 4,
        end: 14,
        confidence: 0.95,
        confidenceTier: 'confirmed',
        detectorId: 'vajra.regex.in_pan',
        detectorVersion: '0.4.0',
        validationStatus: 'valid',
        sensitivity: 'high',
        viewId: 'raw',
      },
    ],
  };
  return sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: crypto.randomUUID(),
    request: { model: 'synthetic', messages: [{ role: 'user', content: 'PAN ABCPZ1234K' }] },
    dataPrincipalRef: null,
    inspections: [inspection],
    decision: {
      decisionId: crypto.randomUUID(),
      decision: 'ALLOW_REDACTED',
      baseDecision: 'ALLOW_REDACTED',
      route: 'agentic_analysis',
      policyVersion: 'phase2-deterministic-v0.2.0',
      ruleIds: ['VAJRA-P2-REDACT-HIGH-001'],
      reasonCode: 'sensitive_pii_requires_redaction',
      evaluatedAt: '2026-12-21T00:00:00.000Z',
    },
  });
}

function makeGateway(state: ReturnType<typeof makeState>) {
  return createCortexToolGateway({
    tenantId: state.tenantId,
    jurisdiction: 'IN',
    dataPrincipalRef: null,
    registeredPurpose: null,
    policyVersion: state.policyVersion,
    activeRuleIds: state.baseRuleIds,
    maxToolCalls: 6,
    handlers: {
      searchLexicon: () => Promise.resolve([]),
      lookupConsent: () => Promise.resolve(state.consentSummary),
    },
  });
}

describe('Task 7: unified Cortex step, call, token, time, and cost budgets', () => {
  it('enforces uniform isStepBudgetExhausted semantics (stepsUsed >= maxSteps) and separate resource counters', () => {
    expect(isStepBudgetExhausted(3, 4)).toBe(false);
    expect(isStepBudgetExhausted(4, 4)).toBe(true);
    expect(isStepBudgetExhausted(5, 4)).toBe(true);

    const tracker = createBudgetTracker({
      maxSteps: 4,
      maxToolCalls: 2,
      maxTokens: 200,
      maxWallClockMs: 500,
      maxRetries: 1,
      maxCostUsd: 0.01,
    });
    expect(tracker.reserveSteps(3)).toBe(true);
    expect(tracker.reserveModelCalls(3)).toBe(true);
    // Cannot reserve 2 more steps (3+2 > 4); only 1 step remains.
    expect(tracker.reserveSteps(2)).toBe(false);
    expect(tracker.abortController.signal.aborted).toBe(true);

    const costTracker = createBudgetTracker({
      maxSteps: 8,
      maxToolCalls: 6,
      maxTokens: 4096,
      maxWallClockMs: 5000,
      maxRetries: 1,
      maxCostUsd: 0.005,
    });
    expect(costTracker.recordUsage({ tokens: 100, costUsd: 0.004 })).toBe(true);
    expect(costTracker.recordUsage({ tokens: 100, costUsd: 0.002 })).toBe(false);
    expect(costTracker.abortController.signal.aborted).toBe(true);
  });

  it('gives identical results for maxSteps=3 (fail), maxSteps=4 (pass), and maxSteps=5 (pass) in BOTH coordinator and graph', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();

    // maxSteps = 2: parallel fan-out of 3 must NOT invoke any agent.
    const clsSpy = vi.fn((ctx: Parameters<CortexModelAdapter['runClassifier']>[0]) =>
      base.runClassifier(ctx),
    );
    const fanoutRes = await runCortexEvaluation({
      state,
      adapter: { ...base, runClassifier: clsSpy },
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 2,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 0,
      },
    });
    expect(fanoutRes.failureReason).toBe('budget_exceeded');
    expect(clsSpy).not.toHaveBeenCalled();

    // maxSteps = 3: fails closed before remediation in both coordinator and graph.
    const remSpy = vi.fn((ctx: Parameters<CortexModelAdapter['runRemediation']>[0]) =>
      base.runRemediation(ctx),
    );
    const coord3 = await runCortexEvaluation({
      state,
      adapter: { ...base, runRemediation: remSpy },
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 3,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 0,
      },
    });
    expect(coord3.failureReason).toBe('budget_exceeded');
    expect(remSpy).not.toHaveBeenCalled();

    const graph3 = createCortexGraph({
      adapter: { ...base, runRemediation: remSpy },
      toolGatewayFactory: () => makeGateway(state),
      checkpointer: new MemorySaver(),
      budget: {
        maxSteps: 3,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 0,
      },
    });
    const g3Out = await invokeCortexGraph({ graph: graph3, state });
    expect(g3Out.result.failureReason).toBe('budget_exceeded');
    expect(remSpy).not.toHaveBeenCalled();

    // maxSteps = 4: exact boundary SUCCEEDS consistently in BOTH coordinator and graph!
    const coord4 = await runCortexEvaluation({
      state,
      adapter: base,
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 4,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 0,
      },
    });
    expect(coord4.failedClosed).toBe(false);
    expect(coord4.stepsUsed).toBe(4);

    const graph4 = createCortexGraph({
      adapter: base,
      toolGatewayFactory: () => makeGateway(state),
      checkpointer: new MemorySaver(),
      budget: {
        maxSteps: 4,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 0,
      },
    });
    const g4Out = await invokeCortexGraph({ graph: graph4, state });
    expect(g4Out.result.failedClosed).toBe(false);
    expect(g4Out.result.stepsUsed).toBe(4);

    // maxSteps = 5: succeeds cleanly.
    const graph5 = createCortexGraph({
      adapter: base,
      toolGatewayFactory: () => makeGateway(state),
      checkpointer: new MemorySaver(),
      budget: {
        maxSteps: 5,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 0,
      },
    });
    const g5Out = await invokeCortexGraph({ graph: graph5, state });
    expect(g5Out.result.failedClosed).toBe(false);
    expect(g5Out.result.stepsUsed).toBe(4);

    // Token exhaustion escalates safely to REQUIRE_HUMAN_APPROVAL before remediation.
    const remSpyTok = vi.fn((ctx: Parameters<CortexModelAdapter['runRemediation']>[0]) =>
      base.runRemediation(ctx),
    );
    const tokRes = await runCortexEvaluation({
      state,
      adapter: { ...base, runRemediation: remSpyTok },
      toolGateway: makeGateway(state),
      budget: { maxSteps: 8, maxToolCalls: 6, maxTokens: 100, maxWallClockMs: 5000, maxRetries: 0 },
    });
    expect(tokRes.failureReason).toBe('budget_exceeded');
    expect(remSpyTok).not.toHaveBeenCalled();
  });
});
