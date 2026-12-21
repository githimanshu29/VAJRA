import { verifyCitations } from '@vajra/lexicon';
import {
  classifierOutputSchema,
  cortexBudgetSchema,
  cortexEvaluationResultSchema,
  cortexSanitizedStateSchema,
  policyAnalystOutputSchema,
  remediationOutputSchema,
  riskAssessorOutputSchema,
  type ClassifierOutput,
  type CortexBudget,
  type CortexEvaluationResult,
  type CortexSanitizedState,
  type DecisionLevel,
  type PolicyAnalystOutput,
  type RemediationOutput,
  type RiskAssessorOutput,
} from '@vajra/shared-types';
import { applyMonotonicRecommendations, maxRestriction } from '@vajra/warden';
import type { CortexModelAdapter } from './adapters.js';
import { createBudgetTracker, isOverBudget, isStepBudgetExhausted } from './budget.js';
import { decisionForFailure, invokeValidatedAgentWithRetry } from './failure-policy.js';
import type { CortexToolGateway } from './tool-gateway.js';

export interface RunCortexEvaluationInput {
  readonly state: CortexSanitizedState;
  readonly adapter: CortexModelAdapter;
  readonly toolGateway: CortexToolGateway;
  readonly budget?: Partial<CortexBudget> | undefined;
  readonly signal?: AbortSignal | undefined;
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

/**
 * Bounded, fail-closed 4-agent Cortex coordinator:
 * - Reserves steps & model calls via unified `createBudgetTracker` BEFORE dispatch.
 * - Parallel Classifier, Policy Analyst, and Risk Assessor with linked AbortSignal.
 * - Class A recoverable JSON/schema/transient errors perform bounded retry + repair hint,
 *   then escalate to >= REQUIRE_HUMAN_APPROVAL if still invalid (never implicit allow).
 * - Class B security boundary violations and forged citations immediately BLOCK (0 retries).
 * - Class C execution failures/budgets/timeouts escalate safely without relaxing Warden.
 */
export async function runCortexEvaluation(
  input: RunCortexEvaluationInput,
): Promise<CortexEvaluationResult> {
  const startedMs = nowMs();
  const state = cortexSanitizedStateSchema.parse(input.state);
  const budget = cortexBudgetSchema.parse(input.budget ?? {});
  const tracker = createBudgetTracker(budget, input.signal);

  let classifier: ClassifierOutput | null = null;
  let policyAnalyst: PolicyAnalystOutput | null = null;
  let riskAssessor: RiskAssessorOutput | null = null;
  let remediation: RemediationOutput | null = null;
  let verifiedCitationCount = 0;

  const buildResult = (
    finalDecision: DecisionLevel,
    failedClosed: boolean,
    failureReason: CortexEvaluationResult['failureReason'],
    rejectedInvalidRecommendations: number,
  ): CortexEvaluationResult => {
    const snap = tracker.snapshot();
    return cortexEvaluationResultSchema.parse({
      threadId: state.threadId,
      adapterId: input.adapter.adapterId,
      adapterVersion: input.adapter.adapterVersion,
      baseDecision: state.baseDecision,
      finalDecision: maxRestriction(state.baseDecision, [finalDecision]),
      failedClosed,
      failureReason,
      stepsUsed: snap.stepsUsed,
      toolCallsUsed: input.toolGateway.getCallCount(),
      tokensUsed: snap.tokensUsed,
      retriesUsed: snap.retriesUsed,
      durationMs: Math.round((nowMs() - startedMs) * 100) / 100,
      classifier,
      policyAnalyst,
      riskAssessor,
      remediation,
      verifiedCitationCount,
      rejectedInvalidRecommendations,
      toolAudit: [...input.toolGateway.getAudit()],
    });
  };

  // Reserve all 3 parallel branch steps BEFORE launching any model/tool call.
  if (!tracker.reserveSteps(3) || !tracker.reserveModelCalls(3)) {
    return buildResult(
      decisionForFailure(state.baseDecision, 'budget_exceeded'),
      true,
      'budget_exceeded',
      0,
    );
  }

  const [clsOut, polOut, riskOut] = await Promise.all([
    invokeValidatedAgentWithRetry({
      schema: classifierOutputSchema,
      maxRetries: budget.maxRetries,
      deadlineMs: tracker.deadlineMs,
      parentSignal: tracker.abortController.signal,
      invoke: ({ signal, repairHint }) =>
        input.adapter.runClassifier({
          state,
          toolGateway: input.toolGateway,
          signal,
          repairHint,
        }),
    }),
    invokeValidatedAgentWithRetry({
      schema: policyAnalystOutputSchema,
      maxRetries: budget.maxRetries,
      deadlineMs: tracker.deadlineMs,
      parentSignal: tracker.abortController.signal,
      invoke: ({ signal, repairHint }) =>
        input.adapter.runPolicyAnalyst({
          state,
          toolGateway: input.toolGateway,
          signal,
          repairHint,
        }),
    }),
    invokeValidatedAgentWithRetry({
      schema: riskAssessorOutputSchema,
      maxRetries: budget.maxRetries,
      deadlineMs: tracker.deadlineMs,
      parentSignal: tracker.abortController.signal,
      invoke: ({ signal, repairHint }) =>
        input.adapter.runRiskAssessor({
          state,
          toolGateway: input.toolGateway,
          signal,
          repairHint,
        }),
    }),
  ]);

  const withinParallelBudget = tracker.recordUsage({
    tokens: clsOut.tokensUsed + polOut.tokensUsed + riskOut.tokensUsed,
    retries: clsOut.retriesUsed + polOut.retriesUsed + riskOut.retriesUsed,
  });

  const branchFailures = [clsOut, polOut, riskOut].filter((r) => !r.ok);
  if (branchFailures.length > 0) {
    const hasSecurityViolation = branchFailures.some(
      (f) => f.failureKind === 'security_boundary_violation',
    );
    const chosenKind = hasSecurityViolation
      ? 'security_boundary_violation'
      : (branchFailures.find((f) => f.failureKind === 'timeout')?.failureKind ??
        branchFailures.find((f) => f.failureKind === 'invalid_agent_output')?.failureKind ??
        'adapter_error');
    const badCount = branchFailures.reduce((sum, f) => sum + f.invalidCount, 0);
    return buildResult(
      decisionForFailure(state.baseDecision, chosenKind),
      true,
      chosenKind,
      badCount,
    );
  }

  if (!clsOut.ok || !polOut.ok || !riskOut.ok) {
    return buildResult(
      decisionForFailure(state.baseDecision, 'adapter_error'),
      true,
      'adapter_error',
      0,
    );
  }

  if (!withinParallelBudget) {
    return buildResult(
      decisionForFailure(state.baseDecision, 'budget_exceeded'),
      true,
      'budget_exceeded',
      0,
    );
  }

  classifier = clsOut.data;
  policyAnalyst = polOut.data;
  riskAssessor = riskOut.data;

  if (policyAnalyst.citations.length > 0) {
    const citationCheck = verifyCitations(
      policyAnalyst.citations,
      input.toolGateway.getRetrievedPassages(),
    );
    if (!citationCheck.valid) {
      return buildResult('BLOCK', true, 'forged_citation', citationCheck.rejectedCount);
    }
    verifiedCitationCount = citationCheck.verifiedCount;
  }

  // Uniform pre-dispatch step-budget check before invoking Remediation.
  const preRemSnap = tracker.snapshot();
  if (
    isStepBudgetExhausted(preRemSnap.stepsUsed, budget.maxSteps) ||
    !tracker.reserveSteps(1) ||
    !tracker.reserveModelCalls(1)
  ) {
    return buildResult(
      decisionForFailure(state.baseDecision, 'budget_exceeded'),
      true,
      'budget_exceeded',
      0,
    );
  }

  const remOut = await invokeValidatedAgentWithRetry({
    schema: remediationOutputSchema,
    maxRetries: budget.maxRetries,
    deadlineMs: tracker.deadlineMs,
    parentSignal: tracker.abortController.signal,
    invoke: ({ signal, repairHint }) =>
      input.adapter.runRemediation({
        state,
        toolGateway: input.toolGateway,
        classifier: clsOut.data,
        policyAnalyst: polOut.data,
        riskAssessor: riskOut.data,
        signal,
        repairHint,
      }),
  });

  const withinRemBudget = tracker.recordUsage({
    tokens: remOut.tokensUsed,
    retries: remOut.retriesUsed,
  });

  if (!remOut.ok) {
    return buildResult(
      decisionForFailure(state.baseDecision, remOut.failureKind),
      true,
      remOut.failureKind,
      remOut.invalidCount,
    );
  }

  const finalSnap = tracker.snapshot();
  if (
    !withinRemBudget ||
    isOverBudget(
      {
        stepsUsed: finalSnap.stepsUsed,
        toolCallsUsed: input.toolGateway.getCallCount(),
        tokensUsed: finalSnap.tokensUsed,
        modelCallsUsed: finalSnap.modelCallsUsed,
        costUsd: finalSnap.costUsd,
      },
      budget,
    )
  ) {
    return buildResult(
      decisionForFailure(state.baseDecision, 'budget_exceeded'),
      true,
      'budget_exceeded',
      0,
    );
  }

  remediation = remOut.data;
  const tightened = applyMonotonicRecommendations(state.baseDecision, [
    riskAssessor.recommendedDecision,
    remediation.recommendedDecision,
  ]);

  return buildResult(
    tightened.decision,
    tightened.failedClosed,
    tightened.failedClosed ? 'invalid_agent_output' : null,
    tightened.rejectedInvalidCount,
  );
}
