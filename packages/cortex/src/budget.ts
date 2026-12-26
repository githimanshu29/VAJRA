import type { CortexBudget } from '@vajra/shared-types';

/**
 * Single authoritative pre-dispatch step-budget check shared across
 * Coordinator and LangGraph nodes: a new step may NOT start once
 * `stepsUsed >= maxSteps`.
 */
export function isStepBudgetExhausted(stepsUsed: number, maxSteps: number): boolean {
  return stepsUsed >= maxSteps;
}

export interface BudgetUsageSnapshot {
  readonly stepsUsed: number;
  readonly modelCallsUsed: number;
  readonly toolCallsUsed: number;
  readonly retriesUsed: number;
  readonly tokensUsed: number;
  readonly costUsd: number;
  readonly elapsedMs: number;
}

/**
 * Single authoritative post-execution overflow check: completing the exact
 * `maxSteps`-th authorized step is valid; exceeding `maxSteps` or any resource
 * cap fails closed to `budget_exceeded`.
 */
export function isOverBudget(
  usage: {
    readonly stepsUsed: number;
    readonly toolCallsUsed: number;
    readonly tokensUsed: number;
    readonly costUsd?: number | undefined;
    readonly modelCallsUsed?: number | undefined;
  },
  budget: CortexBudget,
): boolean {
  if (usage.stepsUsed > budget.maxSteps) return true;
  if (usage.toolCallsUsed > budget.maxToolCalls) return true;
  if (usage.tokensUsed > budget.maxTokens) return true;
  if (budget.maxModelCalls !== undefined && (usage.modelCallsUsed ?? 0) > budget.maxModelCalls) {
    return true;
  }
  if (budget.maxCostUsd !== undefined && (usage.costUsd ?? 0) > budget.maxCostUsd) {
    return true;
  }
  return false;
}

export interface CortexBudgetTracker {
  readonly abortController: AbortController;
  readonly deadlineMs: number;
  reserveSteps(count: number): boolean;
  reserveModelCalls(count: number): boolean;
  recordUsage(delta: {
    readonly tokens?: number | undefined;
    readonly toolCalls?: number | undefined;
    readonly retries?: number | undefined;
    readonly costUsd?: number | undefined;
  }): boolean;
  snapshot(): BudgetUsageSnapshot;
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

/**
 * Reservation-first resource tracker enforcing separate counters for graph steps,
 * model invocations, tool calls, retries, tokens, wall-clock time, and cost.
 * Fires `abortController.abort()` immediately upon any breach.
 */
export function createBudgetTracker(
  budget: CortexBudget,
  parentSignal?: AbortSignal,
): CortexBudgetTracker {
  const startedMs = nowMs();
  const deadlineMs = startedMs + budget.maxWallClockMs;
  const maxModelCalls = budget.maxModelCalls ?? budget.maxSteps * (budget.maxRetries + 1);
  const abortController = new AbortController();

  if (parentSignal !== undefined) {
    if (parentSignal.aborted) {
      abortController.abort(new Error('parent_aborted'));
    } else {
      parentSignal.addEventListener(
        'abort',
        () => {
          abortController.abort(new Error('parent_aborted'));
        },
        { once: true },
      );
    }
  }

  let stepsUsed = 0;
  let modelCallsUsed = 0;
  let toolCallsUsed = 0;
  let retriesUsed = 0;
  let tokensUsed = 0;
  let costUsd = 0;

  const trip = (reason: string): false => {
    if (!abortController.signal.aborted) {
      abortController.abort(new Error(reason));
    }
    return false;
  };

  return {
    abortController,
    deadlineMs,

    reserveSteps(count: number): boolean {
      if (count <= 0) return true;
      if (nowMs() >= deadlineMs || abortController.signal.aborted) {
        return trip('wall_clock_exhausted');
      }
      if (stepsUsed + count > budget.maxSteps) {
        return trip('step_budget_exceeded');
      }
      stepsUsed += count;
      return true;
    },

    reserveModelCalls(count: number): boolean {
      if (count <= 0) return true;
      if (nowMs() >= deadlineMs || abortController.signal.aborted) {
        return trip('wall_clock_exhausted');
      }
      if (
        tokensUsed >= budget.maxTokens ||
        (budget.maxCostUsd !== undefined && costUsd >= budget.maxCostUsd)
      )
        return trip('resource_budget_exhausted');
      if (modelCallsUsed + count > maxModelCalls) {
        return trip('model_call_budget_exceeded');
      }
      modelCallsUsed += count;
      return true;
    },

    recordUsage(delta): boolean {
      tokensUsed += delta.tokens ?? 0;
      toolCallsUsed += delta.toolCalls ?? 0;
      retriesUsed += delta.retries ?? 0;
      costUsd += delta.costUsd ?? 0;
      if (
        tokensUsed > budget.maxTokens ||
        toolCallsUsed > budget.maxToolCalls ||
        (budget.maxCostUsd !== undefined && costUsd > budget.maxCostUsd)
      ) {
        return trip('resource_budget_exceeded');
      }
      return true;
    },

    snapshot(): BudgetUsageSnapshot {
      return {
        stepsUsed,
        modelCallsUsed,
        toolCallsUsed,
        retriesUsed,
        tokensUsed,
        costUsd,
        elapsedMs: Math.round((nowMs() - startedMs) * 100) / 100,
      };
    },
  };
}
