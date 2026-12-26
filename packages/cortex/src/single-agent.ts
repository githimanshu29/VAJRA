import {
  cortexBudgetSchema,
  cortexSanitizedStateSchema,
  riskAssessorOutputSchema,
  type CortexBudget,
  type CortexSanitizedState,
  type DecisionLevel,
  type RiskAssessorOutput,
} from '@vajra/shared-types';
import { maxRestriction } from '@vajra/warden';
import {
  decisionForFailure,
  invokeValidatedAgentWithRetry,
  type CortexFailureKind,
} from './failure-policy.js';
import type { CortexModelAdapter } from './adapters.js';
import type { CortexToolGateway } from './tool-gateway.js';

export interface RunSingleAgentInput {
  readonly state: CortexSanitizedState;
  readonly adapter: CortexModelAdapter;
  readonly toolGateway: CortexToolGateway;
  readonly budget?: Partial<CortexBudget> | undefined;
}

export interface SingleAgentEvaluationResult {
  readonly threadId: string;
  readonly adapterId: string;
  readonly adapterVersion: string;
  readonly baseDecision: DecisionLevel;
  readonly finalDecision: DecisionLevel;
  readonly failedClosed: boolean;
  readonly failureReason: CortexFailureKind | null;
  readonly stepsUsed: number;
  readonly toolCallsUsed: number;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly tokensUsed: number;
  readonly durationMs: number;
  readonly fromCassette: boolean;
  readonly riskAssessor: RiskAssessorOutput | null;
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

/**
 * Arm B single-agent contextual analyzer:
 * executes exactly one model call (`runRiskAssessor`), validates output with Zod,
 * and joins monotonically with Warden (`maxRestriction`). Never relaxes `baseDecision`.
 */
export async function runSingleAgentEvaluation(
  input: RunSingleAgentInput,
): Promise<SingleAgentEvaluationResult> {
  const startedMs = nowMs();
  const state = cortexSanitizedStateSchema.parse(input.state);
  const budget = cortexBudgetSchema.parse(input.budget ?? {});

  const finish = (
    finalDecision: DecisionLevel,
    failedClosed: boolean,
    failureReason: SingleAgentEvaluationResult['failureReason'],
    stepsUsed: number,
    inputTokens: number,
    outputTokens: number,
    tokensUsed: number,
    fromCassette: boolean,
    riskAssessor: RiskAssessorOutput | null,
  ): SingleAgentEvaluationResult => ({
    threadId: state.threadId,
    adapterId: input.adapter.adapterId,
    adapterVersion: input.adapter.adapterVersion,
    baseDecision: state.baseDecision,
    finalDecision: maxRestriction(state.baseDecision, [finalDecision]),
    failedClosed,
    failureReason,
    stepsUsed,
    toolCallsUsed: input.toolGateway.getCallCount(),
    inputTokens,
    outputTokens,
    tokensUsed,
    durationMs: Math.round((nowMs() - startedMs) * 100) / 100,
    fromCassette,
    riskAssessor,
  });

  if (budget.maxCostUsd === 0)
    return finish('REQUIRE_HUMAN_APPROVAL', true, 'budget_exceeded', 0, 0, 0, 0, false, null);
  let fromCassette = false;
  const result = await invokeValidatedAgentWithRetry({
    schema: riskAssessorOutputSchema,
    maxRetries: 0,
    deadlineMs: startedMs + budget.maxWallClockMs,
    invoke: ({ signal }) =>
      input.adapter.runRiskAssessor({
        state,
        toolGateway: input.toolGateway,
        signal,
        reserveFallback: () => false,
      }),
    onUsage: (res) => {
      fromCassette = res.fromCassette === true;
      return (
        res.tokensUsed <= budget.maxTokens &&
        input.toolGateway.getCallCount() <= budget.maxToolCalls &&
        (budget.maxCostUsd === undefined ||
          (res.costUsd !== undefined && res.costUsd <= budget.maxCostUsd))
      );
    },
  });
  return finish(
    result.ok
      ? result.data.recommendedDecision
      : decisionForFailure(state.baseDecision, result.failureKind),
    !result.ok,
    result.ok ? null : result.failureKind,
    result.attemptsUsed,
    result.inputTokens,
    result.outputTokens,
    result.tokensUsed,
    fromCassette,
    result.ok ? result.data : null,
  );
}
