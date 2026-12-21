import {
  Annotation,
  Command,
  END,
  interrupt,
  START,
  StateGraph,
  type BaseCheckpointSaver,
} from '@langchain/langgraph';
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
  type CortexToolAuditEntry,
  type DecisionLevel,
  type PolicyAnalystOutput,
  type RemediationOutput,
  type RetrievedPassage,
  type RiskAssessorOutput,
} from '@vajra/shared-types';
import { applyMonotonicRecommendations, maxRestriction } from '@vajra/warden';
import { z } from 'zod';
import type { CortexModelAdapter } from './adapters.js';
import type { CortexToolGateway } from './tool-gateway.js';

export const humanReviewResumeSchema = z.strictObject({
  outcome: z.enum(['approved_for_resubmission', 'rejected']),
  note: z.string().max(256).optional(),
});
export type HumanReviewResume = z.infer<typeof humanReviewResumeSchema>;
export type HumanReviewOutcome = HumanReviewResume['outcome'];

export const cortexInterruptPayloadSchema = z.strictObject({
  threadId: z.uuid(),
  tenantId: z.uuid(),
  requestId: z.uuid(),
  policyVersion: z.string().min(1),
  baseDecision: z.enum(['ALLOW_UNMODIFIED', 'ALLOW_REDACTED', 'REQUIRE_HUMAN_APPROVAL', 'BLOCK']),
  finalDecision: z.enum(['ALLOW_UNMODIFIED', 'ALLOW_REDACTED', 'REQUIRE_HUMAN_APPROVAL', 'BLOCK']),
  ruleIds: z.array(z.string()),
  entityCategories: z.array(z.string()),
  obfuscationDetected: z.boolean(),
  verifiedCitationCount: z.number().int().min(0),
});
export type CortexInterruptPayload = z.infer<typeof cortexInterruptPayloadSchema>;

const CortexGraphAnnotation = Annotation.Root({
  inputState: Annotation<CortexSanitizedState>(),
  startedAtMs: Annotation<number>(),
  classifier: Annotation<ClassifierOutput | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  policyAnalyst: Annotation<PolicyAnalystOutput | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  riskAssessor: Annotation<RiskAssessorOutput | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  remediation: Annotation<RemediationOutput | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  retrievedPassages: Annotation<readonly RetrievedPassage[]>({
    reducer: (_prev, next) => next,
    default: () => [],
  }),
  nodeErrors: Annotation<readonly ('invalid_agent_output' | 'adapter_error' | 'timeout')[]>({
    reducer: (prev, next) => [...prev, ...next],
    default: () => [],
  }),
  verifiedCitationCount: Annotation<number>({
    reducer: (_prev, next) => next,
    default: () => 0,
  }),
  stepsUsed: Annotation<number>({
    reducer: (prev, next) => prev + next,
    default: () => 0,
  }),
  toolCallsUsed: Annotation<number>({
    reducer: (prev, next) => prev + next,
    default: () => 0,
  }),
  tokensUsed: Annotation<number>({
    reducer: (prev, next) => prev + next,
    default: () => 0,
  }),
  toolAudit: Annotation<readonly CortexToolAuditEntry[]>({
    reducer: (prev, next) => [...prev, ...next],
    default: () => [],
  }),
  finalDecision: Annotation<DecisionLevel>({
    reducer: (_prev, next) => next,
    default: () => 'BLOCK',
  }),
  failedClosed: Annotation<boolean>({
    reducer: (_prev, next) => next,
    default: () => false,
  }),
  failureReason: Annotation<CortexEvaluationResult['failureReason']>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  rejectedInvalidRecommendations: Annotation<number>({
    reducer: (prev, next) => prev + next,
    default: () => 0,
  }),
  humanReviewOutcome: Annotation<HumanReviewOutcome | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
});

type GraphState = typeof CortexGraphAnnotation.State;

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

class GraphNodeTimeoutError extends Error {}

async function callWithTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  if (timeoutMs <= 0) {
    throw new GraphNodeTimeoutError('Cortex node exceeded wall-clock budget.');
  }
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new GraphNodeTimeoutError('Cortex node exceeded wall-clock budget.'));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export interface CreateCortexGraphOptions {
  readonly adapter: CortexModelAdapter;
  readonly toolGatewayFactory: (state: CortexSanitizedState) => CortexToolGateway;
  readonly checkpointer: BaseCheckpointSaver;
  readonly budget?: Partial<CortexBudget> | undefined;
}

export interface CortexGraphRunOutput {
  readonly interrupted: boolean;
  readonly interruptPayload: CortexInterruptPayload | null;
  readonly humanReviewOutcome: HumanReviewOutcome | null;
  readonly result: CortexEvaluationResult;
}

export interface CortexGraphHandle {
  readonly adapterId: string;
  readonly adapterVersion: string;
  readonly budget: CortexBudget;
  readonly compiled: {
    invoke(input: unknown, config: { configurable: { thread_id: string } }): Promise<GraphState>;
    getState(config: { configurable: { thread_id: string } }): Promise<{
      values: GraphState;
      tasks: ReadonlyArray<{ interrupts?: ReadonlyArray<{ value?: unknown }> }>;
    }>;
  };
}

/**
 * Builds the spec §2.4 LangGraph.js Cortex workflow:
 *   PREP -> [Classifier, PolicyAnalyst, RiskAssessor] -> JOIN -> Remediation
 *        -> VALIDATE_AND_WARDEN -> (REQUIRE_HUMAN_APPROVAL ? interrupt : END)
 *
 * Security invariants:
 * - State contains strictly sanitized metadata (zero raw prompts, PII, keys, or token maps).
 * - Only validated Zod outputs are checkpointed; forged citations / invalid outputs fail closed to BLOCK.
 * - Human resume records `approved_for_resubmission | rejected` only; it never relaxes `finalDecision`
 *   (actual execution must re-run ADR-0006 verification, PII inspection, Warden, and egress re-scan).
 */
export function createCortexGraph(options: CreateCortexGraphOptions): CortexGraphHandle {
  const budget = cortexBudgetSchema.parse(options.budget ?? {});

  const graph = new StateGraph(CortexGraphAnnotation)
    .addNode('prepare', (state) => {
      const sanitized = cortexSanitizedStateSchema.parse(state.inputState);
      return {
        inputState: sanitized,
        startedAtMs: nowMs(),
        finalDecision: sanitized.baseDecision,
        failedClosed: false,
        failureReason: null,
        classifier: null,
        policyAnalyst: null,
        riskAssessor: null,
        remediation: null,
        retrievedPassages: [],
        verifiedCitationCount: 0,
        humanReviewOutcome: null,
      };
    })
    .addNode('run_classifier', async (state) => {
      const gateway = options.toolGatewayFactory(state.inputState);
      try {
        const remaining = state.startedAtMs + budget.maxWallClockMs - nowMs();
        const res = await callWithTimeout(
          options.adapter.runClassifier({ state: state.inputState, toolGateway: gateway }),
          remaining,
        );
        const parsed = classifierOutputSchema.safeParse(res.output);
        if (!parsed.success) {
          return {
            stepsUsed: 1,
            tokensUsed: res.tokensUsed,
            toolCallsUsed: gateway.getCallCount(),
            toolAudit: [...gateway.getAudit()],
            nodeErrors: ['invalid_agent_output' as const],
            rejectedInvalidRecommendations: 1,
          };
        }
        return {
          stepsUsed: 1,
          tokensUsed: res.tokensUsed,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          classifier: parsed.data,
        };
      } catch (err) {
        return {
          stepsUsed: 1,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          nodeErrors: [
            err instanceof GraphNodeTimeoutError
              ? ('timeout' as const)
              : ('adapter_error' as const),
          ],
        };
      }
    })
    .addNode('run_policy_analyst', async (state) => {
      const gateway = options.toolGatewayFactory(state.inputState);
      try {
        const remaining = state.startedAtMs + budget.maxWallClockMs - nowMs();
        const res = await callWithTimeout(
          options.adapter.runPolicyAnalyst({ state: state.inputState, toolGateway: gateway }),
          remaining,
        );
        const parsed = policyAnalystOutputSchema.safeParse(res.output);
        if (!parsed.success) {
          return {
            stepsUsed: 1,
            tokensUsed: res.tokensUsed,
            toolCallsUsed: gateway.getCallCount(),
            toolAudit: [...gateway.getAudit()],
            retrievedPassages: [...gateway.getRetrievedPassages()],
            nodeErrors: ['invalid_agent_output' as const],
            rejectedInvalidRecommendations: 1,
          };
        }
        return {
          stepsUsed: 1,
          tokensUsed: res.tokensUsed,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          retrievedPassages: [...gateway.getRetrievedPassages()],
          policyAnalyst: parsed.data,
        };
      } catch (err) {
        return {
          stepsUsed: 1,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          retrievedPassages: [...gateway.getRetrievedPassages()],
          nodeErrors: [
            err instanceof GraphNodeTimeoutError
              ? ('timeout' as const)
              : ('adapter_error' as const),
          ],
        };
      }
    })
    .addNode('run_risk_assessor', async (state) => {
      const gateway = options.toolGatewayFactory(state.inputState);
      try {
        const remaining = state.startedAtMs + budget.maxWallClockMs - nowMs();
        const res = await callWithTimeout(
          options.adapter.runRiskAssessor({ state: state.inputState, toolGateway: gateway }),
          remaining,
        );
        const parsed = riskAssessorOutputSchema.safeParse(res.output);
        if (!parsed.success) {
          return {
            stepsUsed: 1,
            tokensUsed: res.tokensUsed,
            toolCallsUsed: gateway.getCallCount(),
            toolAudit: [...gateway.getAudit()],
            nodeErrors: ['invalid_agent_output' as const],
            rejectedInvalidRecommendations: 1,
          };
        }
        return {
          stepsUsed: 1,
          tokensUsed: res.tokensUsed,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          riskAssessor: parsed.data,
        };
      } catch (err) {
        return {
          stepsUsed: 1,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          nodeErrors: [
            err instanceof GraphNodeTimeoutError
              ? ('timeout' as const)
              : ('adapter_error' as const),
          ],
        };
      }
    })
    .addNode('join', (state) => {
      if (state.nodeErrors.includes('invalid_agent_output')) {
        return {
          finalDecision: 'BLOCK' as const,
          failedClosed: true,
          failureReason: 'invalid_agent_output' as const,
        };
      }
      if (state.nodeErrors.includes('timeout')) {
        return {
          finalDecision: maxRestriction(state.inputState.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
          failedClosed: true,
          failureReason: 'timeout' as const,
        };
      }
      if (state.nodeErrors.includes('adapter_error')) {
        return {
          finalDecision: maxRestriction(state.inputState.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
          failedClosed: true,
          failureReason: 'adapter_error' as const,
        };
      }
      if (
        state.tokensUsed > budget.maxTokens ||
        state.toolCallsUsed > budget.maxToolCalls ||
        state.stepsUsed >= budget.maxSteps
      ) {
        return {
          finalDecision: maxRestriction(state.inputState.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
          failedClosed: true,
          failureReason: 'budget_exceeded' as const,
        };
      }
      if (
        state.classifier === null ||
        state.policyAnalyst === null ||
        state.riskAssessor === null
      ) {
        return {
          finalDecision: 'BLOCK' as const,
          failedClosed: true,
          failureReason: 'invalid_agent_output' as const,
        };
      }
      if (state.policyAnalyst.citations.length > 0) {
        const check = verifyCitations(state.policyAnalyst.citations, state.retrievedPassages);
        if (!check.valid) {
          return {
            finalDecision: 'BLOCK' as const,
            failedClosed: true,
            failureReason: 'forged_citation' as const,
            rejectedInvalidRecommendations: check.rejectedCount,
          };
        }
        return { verifiedCitationCount: check.verifiedCount };
      }
      return { verifiedCitationCount: 0 };
    })
    .addNode('run_remediation', async (state) => {
      if (
        state.classifier === null ||
        state.policyAnalyst === null ||
        state.riskAssessor === null
      ) {
        return {
          finalDecision: 'BLOCK' as const,
          failedClosed: true,
          failureReason: 'invalid_agent_output' as const,
        };
      }
      const gateway = options.toolGatewayFactory(state.inputState);
      try {
        const remaining = state.startedAtMs + budget.maxWallClockMs - nowMs();
        const res = await callWithTimeout(
          options.adapter.runRemediation({
            state: state.inputState,
            toolGateway: gateway,
            classifier: state.classifier,
            policyAnalyst: state.policyAnalyst,
            riskAssessor: state.riskAssessor,
          }),
          remaining,
        );
        const parsed = remediationOutputSchema.safeParse(res.output);
        if (!parsed.success) {
          return {
            stepsUsed: 1,
            tokensUsed: res.tokensUsed,
            toolCallsUsed: gateway.getCallCount(),
            toolAudit: [...gateway.getAudit()],
            finalDecision: 'BLOCK' as const,
            failedClosed: true,
            failureReason: 'invalid_agent_output' as const,
            rejectedInvalidRecommendations: 1,
          };
        }
        return {
          stepsUsed: 1,
          tokensUsed: res.tokensUsed,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          remediation: parsed.data,
        };
      } catch (err) {
        return {
          stepsUsed: 1,
          toolCallsUsed: gateway.getCallCount(),
          toolAudit: [...gateway.getAudit()],
          finalDecision: maxRestriction(state.inputState.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
          failedClosed: true,
          failureReason:
            err instanceof GraphNodeTimeoutError
              ? ('timeout' as const)
              : ('adapter_error' as const),
        };
      }
    })
    .addNode('validate_and_warden', (state) => {
      if (state.failedClosed) {
        return {
          finalDecision: maxRestriction(state.inputState.baseDecision, [state.finalDecision]),
        };
      }
      if (
        state.tokensUsed > budget.maxTokens ||
        state.toolCallsUsed > budget.maxToolCalls ||
        state.stepsUsed > budget.maxSteps
      ) {
        return {
          finalDecision: maxRestriction(state.inputState.baseDecision, ['REQUIRE_HUMAN_APPROVAL']),
          failedClosed: true,
          failureReason: 'budget_exceeded' as const,
        };
      }
      if (state.riskAssessor === null || state.remediation === null) {
        return {
          finalDecision: 'BLOCK' as const,
          failedClosed: true,
          failureReason: 'invalid_agent_output' as const,
        };
      }
      const tightened = applyMonotonicRecommendations(state.inputState.baseDecision, [
        state.riskAssessor.recommendedDecision,
        state.remediation.recommendedDecision,
      ]);
      return {
        finalDecision: tightened.decision,
        failedClosed: tightened.failedClosed,
        failureReason: tightened.failedClosed ? ('invalid_agent_output' as const) : null,
        rejectedInvalidRecommendations: tightened.rejectedInvalidCount,
      };
    })
    .addNode('human_approval_interrupt', (state) => {
      const payload = cortexInterruptPayloadSchema.parse({
        threadId: state.inputState.threadId,
        tenantId: state.inputState.tenantId,
        requestId: state.inputState.requestId,
        policyVersion: state.inputState.policyVersion,
        baseDecision: state.inputState.baseDecision,
        finalDecision: state.finalDecision,
        ruleIds: [...state.inputState.baseRuleIds],
        entityCategories: [...new Set(state.inputState.findingSummaries.map((f) => f.entityType))],
        obfuscationDetected: state.inputState.obfuscationDetected,
        verifiedCitationCount: state.verifiedCitationCount,
      });

      const resumeRaw: unknown = interrupt(payload);
      const parsedResume = humanReviewResumeSchema.safeParse(resumeRaw);
      if (!parsedResume.success) {
        return {
          humanReviewOutcome: 'rejected' as const,
          finalDecision: 'BLOCK' as const,
          failedClosed: true,
          failureReason: 'invalid_agent_output' as const,
        };
      }
      // Never relax finalDecision here; actual egress must re-run ADR-0006 full verification.
      return {
        humanReviewOutcome: parsedResume.data.outcome,
      };
    })
    .addEdge(START, 'prepare')
    .addEdge('prepare', 'run_classifier')
    .addEdge('prepare', 'run_policy_analyst')
    .addEdge('prepare', 'run_risk_assessor')
    .addEdge('run_classifier', 'join')
    .addEdge('run_policy_analyst', 'join')
    .addEdge('run_risk_assessor', 'join')
    .addConditionalEdges('join', (state) => (state.failedClosed ? END : 'run_remediation'), [
      'run_remediation',
      END,
    ])
    .addEdge('run_remediation', 'validate_and_warden')
    .addConditionalEdges(
      'validate_and_warden',
      (state) =>
        state.finalDecision === 'REQUIRE_HUMAN_APPROVAL' ? 'human_approval_interrupt' : END,
      ['human_approval_interrupt', END],
    )
    .addEdge('human_approval_interrupt', END);

  const compiled = graph.compile({ checkpointer: options.checkpointer });

  return {
    adapterId: options.adapter.adapterId,
    adapterVersion: options.adapter.adapterVersion,
    budget,
    compiled,
  };
}

function buildRunOutput(
  handle: CortexGraphHandle,
  stateValues: GraphState,
  interrupts: ReadonlyArray<{ value?: unknown }>,
): CortexGraphRunOutput {
  const durationMs = Math.max(0, Math.round((nowMs() - stateValues.startedAtMs) * 100) / 100);
  const result = cortexEvaluationResultSchema.parse({
    threadId: stateValues.inputState.threadId,
    adapterId: handle.adapterId,
    adapterVersion: handle.adapterVersion,
    baseDecision: stateValues.inputState.baseDecision,
    finalDecision: stateValues.finalDecision,
    failedClosed: stateValues.failedClosed,
    failureReason: stateValues.failureReason,
    stepsUsed: stateValues.stepsUsed,
    toolCallsUsed: stateValues.toolCallsUsed,
    tokensUsed: stateValues.tokensUsed,
    durationMs,
    classifier: stateValues.classifier,
    policyAnalyst: stateValues.policyAnalyst,
    riskAssessor: stateValues.riskAssessor,
    remediation: stateValues.remediation,
    verifiedCitationCount: stateValues.verifiedCitationCount,
    rejectedInvalidRecommendations: stateValues.rejectedInvalidRecommendations,
    toolAudit: [...stateValues.toolAudit],
  });

  if (interrupts.length > 0) {
    const parsedPayload = cortexInterruptPayloadSchema.safeParse(interrupts[0]?.value);
    return {
      interrupted: true,
      interruptPayload: parsedPayload.success ? parsedPayload.data : null,
      humanReviewOutcome: stateValues.humanReviewOutcome,
      result,
    };
  }

  return {
    interrupted: false,
    interruptPayload: null,
    humanReviewOutcome: stateValues.humanReviewOutcome,
    result,
  };
}

export async function invokeCortexGraph(input: {
  readonly graph: CortexGraphHandle;
  readonly state: CortexSanitizedState;
}): Promise<CortexGraphRunOutput> {
  const sanitized = cortexSanitizedStateSchema.parse(input.state);
  const config = { configurable: { thread_id: sanitized.threadId } };
  await input.graph.compiled.invoke({ inputState: sanitized }, config);
  const snapshot = await input.graph.compiled.getState(config);
  const interrupts = snapshot.tasks.flatMap((task) => task.interrupts ?? []);
  return buildRunOutput(input.graph, snapshot.values, interrupts);
}

export async function resumeCortexGraphInterrupt(input: {
  readonly graph: CortexGraphHandle;
  readonly threadId: string;
  readonly resume: HumanReviewResume;
}): Promise<CortexGraphRunOutput> {
  const parsedResume = humanReviewResumeSchema.parse(input.resume);
  const config = { configurable: { thread_id: input.threadId } };
  await input.graph.compiled.invoke(new Command({ resume: parsedResume }), config);
  const snapshot = await input.graph.compiled.getState(config);
  const interrupts = snapshot.tasks.flatMap((task) => task.interrupts ?? []);
  return buildRunOutput(input.graph, snapshot.values, interrupts);
}
