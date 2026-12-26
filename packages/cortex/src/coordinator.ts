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
import {
  evaluateContextRisk,
  type CortexAgentCallResult,
  type CortexModelAdapter,
} from './adapters.js';
import { createBudgetTracker, isOverBudget, isStepBudgetExhausted } from './budget.js';
import { decisionForFailure, invokeValidatedAgentWithRetry } from './failure-policy.js';
import type { CortexToolGateway } from './tool-gateway.js';

export interface RunCortexEvaluationInput {
  readonly state: CortexSanitizedState;
  readonly adapter: CortexModelAdapter;
  readonly toolGateway: CortexToolGateway;
  readonly budget?: Partial<CortexBudget> | undefined;
  /** Sentinel can decide an unconditional contextual block without calling a vendor. */
  readonly enforceLocalFloor?: boolean;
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
  const localFloor = input.enforceLocalFloor
    ? evaluateContextRisk(state).recommendedDecision
    : state.baseDecision;
  const budget = cortexBudgetSchema.parse(input.budget ?? {});
  const tracker = createBudgetTracker(budget, input.signal);

  let inputTokens = 0;
  let outputTokens = 0;
  let costKnown = true;
  let exhausted = false;
  const isExhausted = () => exhausted;
  const reserveExtra = () => {
    if (!tracker.reserveModelCalls(1)) {
      exhausted = true;
      return false;
    }
    return true;
  };
  // Charge each response before schema repair. Failed attempts also consume tokens.
  function onUsage(result: CortexAgentCallResult) {
    inputTokens += result.inputTokens ?? result.tokensUsed;
    outputTokens += result.outputTokens ?? 0;
    if (result.costUsd === undefined) costKnown = false;
    if (
      !tracker.recordUsage({ tokens: result.tokensUsed, costUsd: result.costUsd }) ||
      (!costKnown && budget.maxCostUsd !== undefined)
    ) {
      exhausted = true;
      tracker.abortController.abort();
      return false;
    }
    return true;
  }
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
      finalDecision: maxRestriction(localFloor, [
        finalDecision,
        riskAssessor?.recommendedDecision ?? state.baseDecision,
      ]),
      failedClosed,
      failureReason,
      stepsUsed: snap.stepsUsed,
      toolCallsUsed: input.toolGateway.getCallCount(),
      tokensUsed: snap.tokensUsed,
      inputTokens,
      outputTokens,
      modelCallsUsed: snap.modelCallsUsed,
      costUsd: costKnown ? snap.costUsd : null,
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

  if (input.enforceLocalFloor && localFloor === 'BLOCK')
    return buildResult('BLOCK', false, null, 0);
  // Reserve all 3 parallel branch steps BEFORE launching any model/tool call.
  if (budget.maxCostUsd === 0 || !tracker.reserveSteps(3) || !tracker.reserveModelCalls(3)) {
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
      reserveRetry: reserveExtra,
      onUsage,
      deadlineMs: tracker.deadlineMs,
      parentSignal: tracker.abortController.signal,
      invoke: ({ signal, repairHint }) =>
        input.adapter.runClassifier({
          state,
          toolGateway: input.toolGateway,
          reserveFallback: reserveExtra,
          signal,
          repairHint,
        }),
    }),
    invokeValidatedAgentWithRetry({
      schema: policyAnalystOutputSchema,
      maxRetries: budget.maxRetries,
      reserveRetry: reserveExtra,
      onUsage,
      deadlineMs: tracker.deadlineMs,
      parentSignal: tracker.abortController.signal,
      invoke: ({ signal, repairHint }) =>
        input.adapter.runPolicyAnalyst({
          state,
          toolGateway: input.toolGateway,
          reserveFallback: reserveExtra,
          signal,
          repairHint,
        }),
    }),
    invokeValidatedAgentWithRetry({
      schema: riskAssessorOutputSchema,
      maxRetries: budget.maxRetries,
      reserveRetry: reserveExtra,
      onUsage,
      deadlineMs: tracker.deadlineMs,
      parentSignal: tracker.abortController.signal,
      invoke: ({ signal, repairHint }) =>
        input.adapter.runRiskAssessor({
          state,
          toolGateway: input.toolGateway,
          reserveFallback: reserveExtra,
          signal,
          repairHint,
        }),
    }),
  ]);

  const withinParallelBudget = tracker.recordUsage({
    retries: clsOut.retriesUsed + polOut.retriesUsed + riskOut.retriesUsed,
  });

  // Never lose a valid block or forged citation when another branch fails.
  if (riskOut.ok) riskAssessor = riskOut.data;
  if (polOut.ok) {
    policyAnalyst = polOut.data;
    if (policyAnalyst.citations.length > 0) {
      const check = verifyCitations(
        policyAnalyst.citations,
        input.toolGateway.getRetrievedPassages(),
      );
      if (!check.valid) return buildResult('BLOCK', true, 'forged_citation', check.rejectedCount);
      verifiedCitationCount = check.verifiedCount;
    }
  }
  const toolOutcomes = input.toolGateway.getAudit().map((a) => a.outcome);
  if (toolOutcomes.includes('denied_capability'))
    return buildResult('BLOCK', true, 'security_boundary_violation', 1);
  if (toolOutcomes.includes('denied_budget')) exhausted = true;
  const branchFailures = [clsOut, polOut, riskOut].filter((r) => !r.ok);
  if (branchFailures.length > 0) {
    const hasSecurityViolation = branchFailures.some(
      (f) => f.failureKind === 'security_boundary_violation',
    );
    const chosenKind = hasSecurityViolation
      ? 'security_boundary_violation'
      : isExhausted()
        ? 'budget_exceeded'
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

  if (input.toolGateway.getCallCount() > budget.maxToolCalls || isExhausted()) {
    return buildResult('REQUIRE_HUMAN_APPROVAL', true, 'budget_exceeded', 0);
  }
  if (toolOutcomes.includes('error') || toolOutcomes.includes('invalid_input'))
    return buildResult('REQUIRE_HUMAN_APPROVAL', true, 'adapter_error', 0);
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
    reserveRetry: reserveExtra,
    onUsage,
    deadlineMs: tracker.deadlineMs,
    parentSignal: tracker.abortController.signal,
    invoke: ({ signal, repairHint }) =>
      input.adapter.runRemediation({
        state,
        toolGateway: input.toolGateway,
        reserveFallback: reserveExtra,
        classifier: clsOut.data,
        policyAnalyst: polOut.data,
        riskAssessor: riskOut.data,
        signal,
        repairHint,
      }),
  });

  const withinRemBudget = tracker.recordUsage({
    retries: remOut.retriesUsed,
  });

  // A completed response cannot hide a denied or failed remediation tool call.
  const remAudit = input.toolGateway.getAudit().slice(toolOutcomes.length);
  if (remAudit.some((a) => a.outcome === 'denied_capability'))
    return buildResult('BLOCK', true, 'security_boundary_violation', 1);
  if (remAudit.some((a) => a.outcome === 'denied_budget')) exhausted = true;
  if (!remOut.ok) {
    if (isExhausted() && remOut.failureKind !== 'security_boundary_violation')
      return buildResult('REQUIRE_HUMAN_APPROVAL', true, 'budget_exceeded', 0);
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
    isExhausted() ||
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

  const advice = remOut.data;
  const expectedAction = {
    ALLOW_UNMODIFIED: 'allow_as_is',
    ALLOW_REDACTED: 'redact_actionable_pii',
    REQUIRE_HUMAN_APPROVAL: 'request_human_review',
    BLOCK: 'block_request',
  } as const;
  const action = expectedAction[advice.recommendedDecision];
  const inconsistent =
    advice.requiresHumanApproval !== (advice.recommendedDecision === 'REQUIRE_HUMAN_APPROVAL') ||
    !advice.proposedActions.includes(action) ||
    advice.proposedActions.some(
      (a) => a !== action && !(a === 'escalate_obfuscation' && state.obfuscationDetected),
    );
  if (inconsistent || remAudit.some((a) => a.outcome !== 'ok')) {
    return buildResult(
      maxRestriction('REQUIRE_HUMAN_APPROVAL', [advice.recommendedDecision]),
      true,
      inconsistent ? 'invalid_agent_output' : 'adapter_error',
      1,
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
