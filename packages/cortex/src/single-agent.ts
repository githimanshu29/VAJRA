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
import { CortexAdapterError, type CortexModelAdapter } from './adapters.js';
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
  readonly failureReason:
    'invalid_agent_output' | 'budget_exceeded' | 'timeout' | 'adapter_error' | null;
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
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, budget.maxWallClockMs);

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

  try {
    if (budget.maxSteps < 1) {
      return finish('REQUIRE_HUMAN_APPROVAL', true, 'budget_exceeded', 0, 0, 0, 0, false, null);
    }

    const res = await input.adapter.runRiskAssessor({
      state,
      toolGateway: input.toolGateway,
      signal: controller.signal,
    });
    const inTok = res.inputTokens ?? res.tokensUsed;
    const outTok = res.outputTokens ?? 0;

    if (res.tokensUsed > budget.maxTokens) {
      return finish(
        'REQUIRE_HUMAN_APPROVAL',
        true,
        'budget_exceeded',
        1,
        inTok,
        outTok,
        res.tokensUsed,
        res.fromCassette === true,
        null,
      );
    }

    const parsed = riskAssessorOutputSchema.safeParse(res.output);
    if (!parsed.success) {
      return finish(
        'REQUIRE_HUMAN_APPROVAL',
        true,
        'invalid_agent_output',
        1,
        inTok,
        outTok,
        res.tokensUsed,
        res.fromCassette === true,
        null,
      );
    }

    return finish(
      parsed.data.recommendedDecision,
      false,
      null,
      1,
      inTok,
      outTok,
      res.tokensUsed,
      res.fromCassette === true,
      parsed.data,
    );
  } catch (err) {
    const isTimeout =
      controller.signal.aborted ||
      (err instanceof CortexAdapterError && err.safeCode === 'provider_timeout_or_abort');
    return finish(
      'REQUIRE_HUMAN_APPROVAL',
      true,
      isTimeout ? 'timeout' : 'adapter_error',
      1,
      0,
      0,
      0,
      false,
      null,
    );
  } finally {
    clearTimeout(timer);
  }
}
