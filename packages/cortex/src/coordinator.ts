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
import type { CortexAgentCallResult, CortexModelAdapter } from './adapters.js';
import type { CortexToolGateway } from './tool-gateway.js';

export interface RunCortexEvaluationInput {
  readonly state: CortexSanitizedState;
  readonly adapter: CortexModelAdapter;
  readonly toolGateway: CortexToolGateway;
  readonly budget?: Partial<CortexBudget> | undefined;
}

class CortexTimeoutError extends Error {
  constructor() {
    super('Cortex execution exceeded wall-clock budget.');
    this.name = 'CortexTimeoutError';
  }
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

async function withTimeout<T>(promise: Promise<T>, remainingMs: number): Promise<T> {
  if (remainingMs <= 0) {
    throw new CortexTimeoutError();
  }
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new CortexTimeoutError());
        }, remainingMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

async function runWithRetry(
  fn: () => Promise<CortexAgentCallResult>,
  maxRetries: number,
  deadlineMs: number,
): Promise<CortexAgentCallResult> {
  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const remaining = deadlineMs - nowMs();
      return await withTimeout(fn(), remaining);
    } catch (err) {
      lastError = err;
      if (err instanceof CortexTimeoutError) {
        throw err;
      }
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Cortex agent failed.');
}

function extractRawRecommendation(raw: unknown): unknown {
  if (typeof raw === 'object' && raw !== null && 'recommendedDecision' in raw) {
    return raw.recommendedDecision;
  }
  return undefined;
}

/**
 * Bounded, fail-closed 4-agent Cortex coordinator (Slice 4A):
 * - Runs Classifier, Policy Analyst, and Risk Assessor in parallel (independent read-only branches).
 * - Validates every output with Zod and verifies every Lexicon citation against passages
 *   actually retrieved through the Tool Gateway in this run.
 * - Joins recommendations strictly monotonically through Warden (`applyMonotonicRecommendations`).
 * - Invalid outputs / forged citations fail closed to BLOCK; timeout / budget exhaustion
 *   escalates safely to >= REQUIRE_HUMAN_APPROVAL (never relaxing baseDecision).
 */
export async function runCortexEvaluation(
  input: RunCortexEvaluationInput,
): Promise<CortexEvaluationResult> {
  const startedMs = nowMs();
  const state = cortexSanitizedStateSchema.parse(input.state);
  const budget = cortexBudgetSchema.parse(input.budget ?? {});
  const deadlineMs = startedMs + budget.maxWallClockMs;

  let stepsUsed = 0;
  let tokensUsed = 0;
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
  ): CortexEvaluationResult =>
    cortexEvaluationResultSchema.parse({
      threadId: state.threadId,
      adapterId: input.adapter.adapterId,
      adapterVersion: input.adapter.adapterVersion,
      baseDecision: state.baseDecision,
      finalDecision,
      failedClosed,
      failureReason,
      stepsUsed,
      toolCallsUsed: input.toolGateway.getCallCount(),
      tokensUsed,
      durationMs: Math.round((nowMs() - startedMs) * 100) / 100,
      classifier,
      policyAnalyst,
      riskAssessor,
      remediation,
      verifiedCitationCount,
      rejectedInvalidRecommendations,
      toolAudit: [...input.toolGateway.getAudit()],
    });

  try {
    if (budget.maxSteps < 4) {
      return buildResult(
        maxRestriction(state.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
        true,
        'budget_exceeded',
        0,
      );
    }

    const ctx = { state, toolGateway: input.toolGateway };
    const [clsRes, polRes, riskRes] = await Promise.all([
      runWithRetry(() => input.adapter.runClassifier(ctx), budget.maxRetries, deadlineMs),
      runWithRetry(() => input.adapter.runPolicyAnalyst(ctx), budget.maxRetries, deadlineMs),
      runWithRetry(() => input.adapter.runRiskAssessor(ctx), budget.maxRetries, deadlineMs),
    ]);

    stepsUsed += 3;
    tokensUsed += clsRes.tokensUsed + polRes.tokensUsed + riskRes.tokensUsed;

    if (tokensUsed > budget.maxTokens) {
      return buildResult(
        maxRestriction(state.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
        true,
        'budget_exceeded',
        0,
      );
    }

    const parsedCls = classifierOutputSchema.safeParse(clsRes.output);
    const parsedPol = policyAnalystOutputSchema.safeParse(polRes.output);
    const parsedRisk = riskAssessorOutputSchema.safeParse(riskRes.output);
    if (!parsedCls.success || !parsedPol.success || !parsedRisk.success) {
      const badCount =
        (parsedCls.success ? 0 : 1) + (parsedPol.success ? 0 : 1) + (parsedRisk.success ? 0 : 1);
      return buildResult('BLOCK', true, 'invalid_agent_output', badCount);
    }

    classifier = parsedCls.data;
    policyAnalyst = parsedPol.data;
    riskAssessor = parsedRisk.data;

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

    const remRes = await runWithRetry(
      () =>
        input.adapter.runRemediation({
          state,
          toolGateway: input.toolGateway,
          classifier: parsedCls.data,
          policyAnalyst: parsedPol.data,
          riskAssessor: parsedRisk.data,
        }),
      budget.maxRetries,
      deadlineMs,
    );
    stepsUsed += 1;
    tokensUsed += remRes.tokensUsed;

    if (tokensUsed > budget.maxTokens || stepsUsed > budget.maxSteps) {
      return buildResult(
        maxRestriction(state.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
        true,
        'budget_exceeded',
        0,
      );
    }

    const parsedRem = remediationOutputSchema.safeParse(remRes.output);
    if (!parsedRem.success) {
      const recCheck = applyMonotonicRecommendations(state.baseDecision, [
        riskAssessor.recommendedDecision,
        extractRawRecommendation(remRes.output),
      ]);
      return buildResult(
        'BLOCK',
        true,
        'invalid_agent_output',
        Math.max(1, recCheck.rejectedInvalidCount),
      );
    }

    remediation = parsedRem.data;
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
  } catch (err) {
    if (err instanceof CortexTimeoutError) {
      return buildResult(
        maxRestriction(state.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
        true,
        'timeout',
        0,
      );
    }
    return buildResult(
      maxRestriction(state.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
      true,
      'adapter_error',
      0,
    );
  }
}
