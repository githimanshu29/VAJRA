import type { DecisionLevel } from '@vajra/shared-types';
import { maxRestriction } from '@vajra/warden';
import type { z } from 'zod';
import { CortexAdapterError, type CortexAgentCallResult } from './adapters.js';

export type CortexFailureKind =
  | 'invalid_agent_output'
  | 'forged_citation'
  | 'security_boundary_violation'
  | 'budget_exceeded'
  | 'timeout'
  | 'adapter_error';

export type ValidatedAgentCallOutcome<T> =
  | {
      readonly ok: true;
      readonly data: T;
      readonly tokensUsed: number;
      readonly inputTokens: number;
      readonly outputTokens: number;
      readonly retriesUsed: number;
      readonly attemptsUsed: number;
    }
  | {
      readonly ok: false;
      readonly failureKind: CortexFailureKind;
      readonly tokensUsed: number;
      readonly inputTokens: number;
      readonly outputTokens: number;
      readonly retriesUsed: number;
      readonly attemptsUsed: number;
      readonly invalidCount: number;
    };

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

function computeBackoffWithJitterMs(attempt: number): number {
  const base = Math.min(120, 15 * 2 ** attempt);
  const jitter = Math.floor(Math.random() * 10);
  return Math.min(150, base + jitter);
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Deterministic failure-to-decision mapping shared across Coordinator and LangGraph:
 * - Security boundary violations and forged citations -> immediate BLOCK.
 * - Exhausted recoverable schema errors, timeouts, budgets, and adapter errors
 *   -> >= REQUIRE_HUMAN_APPROVAL (never implicit allow, never relaxes BLOCK).
 */
export function decisionForFailure(
  baseDecision: DecisionLevel,
  kind: CortexFailureKind,
): DecisionLevel {
  if (kind === 'security_boundary_violation' || kind === 'forged_citation') {
    return 'BLOCK';
  }
  return maxRestriction(baseDecision, ['REQUIRE_HUMAN_APPROVAL']);
}

export interface InvokeValidatedOptions<T> {
  readonly schema: z.ZodType<T>;
  readonly maxRetries: number;
  readonly deadlineMs: number;
  readonly parentSignal?: AbortSignal | undefined;
  readonly reserveRetry?: (() => boolean) | undefined;
  readonly onUsage?: ((result: CortexAgentCallResult) => boolean) | undefined;
  readonly invoke: (ctx: {
    readonly signal: AbortSignal;
    readonly repairHint?: string | undefined;
  }) => Promise<CortexAgentCallResult>;
}

/**
 * Executes a single Cortex agent invocation with:
 * - Linked AbortSignal + hard wall-clock deadline (actually aborts in-flight calls).
 * - Immediate zero-retry stop on `security_boundary` or non-retryable adapter errors.
 * - Bounded retry with exponential backoff + jitter and schema-repair hint for
 *   recoverable JSON/schema/transient errors.
 */
export async function invokeValidatedAgentWithRetry<T>(
  options: InvokeValidatedOptions<T>,
): Promise<ValidatedAgentCallOutcome<T>> {
  let totalTokens = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let retriesUsed = 0;
  let attemptsUsed = 0;
  let repairHint: string | undefined;

  for (let attempt = 0; attempt <= options.maxRetries; attempt += 1) {
    const remainingMs = options.deadlineMs - nowMs();
    if (remainingMs <= 0 || options.parentSignal?.aborted === true) {
      return {
        ok: false,
        failureKind: 'timeout',
        tokensUsed: totalTokens,
        inputTokens: totalInputTokens,
        outputTokens: totalOutputTokens,
        retriesUsed,
        attemptsUsed,
        invalidCount: 0,
      };
    }

    if (attempt > 0 && options.reserveRetry?.() === false)
      return {
        ok: false,
        failureKind: 'budget_exceeded',
        tokensUsed: totalTokens,
        inputTokens: totalInputTokens,
        outputTokens: totalOutputTokens,
        retriesUsed,
        attemptsUsed,
        invalidCount: 0,
      };
    attemptsUsed += 1;
    if (attempt > 0) {
      retriesUsed += 1;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(new Error('timeout'));
    }, remainingMs);
    const onParentAbort = (): void => {
      controller.abort(new Error('parent_aborted'));
    };
    options.parentSignal?.addEventListener('abort', onParentAbort, { once: true });

    let rawResult: CortexAgentCallResult | undefined;
    try {
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        controller.signal.addEventListener(
          'abort',
          () => {
            reject(new Error('timeout'));
          },
          { once: true },
        );
      });
      rawResult = await Promise.race([
        options.invoke({ signal: controller.signal, repairHint }),
        timeoutPromise,
      ]);
    } catch (err) {
      if (controller.signal.aborted) {
        return {
          ok: false,
          failureKind: 'timeout',
          tokensUsed: totalTokens,
          inputTokens: totalInputTokens,
          outputTokens: totalOutputTokens,
          retriesUsed,
          attemptsUsed,
          invalidCount: 0,
        };
      }
      if (err instanceof CortexAdapterError) {
        if (err.errorClass === 'security_boundary') {
          return {
            ok: false,
            failureKind: 'security_boundary_violation',
            tokensUsed: totalTokens,
            inputTokens: totalInputTokens,
            outputTokens: totalOutputTokens,
            retriesUsed,
            attemptsUsed,
            invalidCount: 1,
          };
        }
        if (!err.retryable || attempt >= options.maxRetries) {
          return {
            ok: false,
            failureKind:
              err.safeCode === 'provider_timeout_or_abort'
                ? 'timeout'
                : err.errorClass === 'recoverable_model' && !err.retryable
                  ? 'invalid_agent_output'
                  : 'adapter_error',
            tokensUsed: totalTokens,
            inputTokens: totalInputTokens,
            outputTokens: totalOutputTokens,
            retriesUsed,
            attemptsUsed,
            invalidCount: 0,
          };
        }
        repairHint = `Previous call failed (${err.safeCode}); return strict JSON matching schema.`;
        const delay = computeBackoffWithJitterMs(attempt);
        if (options.deadlineMs - nowMs() > delay) {
          await sleep(delay, options.parentSignal);
        }
        continue;
      }
      if (attempt >= options.maxRetries) {
        return {
          ok: false,
          failureKind: 'adapter_error',
          tokensUsed: totalTokens,
          inputTokens: totalInputTokens,
          outputTokens: totalOutputTokens,
          retriesUsed,
          attemptsUsed,
          invalidCount: 0,
        };
      }
      const delay = computeBackoffWithJitterMs(attempt);
      if (options.deadlineMs - nowMs() > delay) {
        await sleep(delay, options.parentSignal);
      }
      continue;
    } finally {
      clearTimeout(timer);
      options.parentSignal?.removeEventListener('abort', onParentAbort);
    }

    totalTokens += rawResult.tokensUsed;
    totalInputTokens += rawResult.inputTokens ?? rawResult.tokensUsed;
    totalOutputTokens += rawResult.outputTokens ?? 0;

    if (options.onUsage?.(rawResult) === false)
      return {
        ok: false,
        failureKind: 'budget_exceeded',
        tokensUsed: totalTokens,
        inputTokens: totalInputTokens,
        outputTokens: totalOutputTokens,
        retriesUsed,
        attemptsUsed,
        invalidCount: 0,
      };
    const parsed = options.schema.safeParse(rawResult.output);
    if (parsed.success) {
      return {
        ok: true,
        data: parsed.data,
        tokensUsed: totalTokens,
        inputTokens: totalInputTokens,
        outputTokens: totalOutputTokens,
        retriesUsed,
        attemptsUsed,
      };
    }

    if (attempt >= options.maxRetries) {
      return {
        ok: false,
        failureKind: 'invalid_agent_output',
        tokensUsed: totalTokens,
        inputTokens: totalInputTokens,
        outputTokens: totalOutputTokens,
        retriesUsed,
        attemptsUsed,
        invalidCount: 1,
      };
    }

    repairHint =
      'Previous output failed strict schema validation. Return ONLY valid JSON matching required fields and types.';
    const delay = computeBackoffWithJitterMs(attempt);
    if (options.deadlineMs - nowMs() > delay) {
      await sleep(delay, options.parentSignal);
    }
  }

  return {
    ok: false,
    failureKind: 'adapter_error',
    tokensUsed: totalTokens,
    inputTokens: totalInputTokens,
    outputTokens: totalOutputTokens,
    retriesUsed,
    attemptsUsed,
    invalidCount: 0,
  };
}
