import type { LlmProviderId } from '@vajra/shared-types';
import {
  CortexAdapterError,
  type CortexAgentCallResult,
  type CortexModelAdapter,
} from './adapters.js';

export interface NamedCortexAdapter {
  readonly id: LlmProviderId;
  readonly adapter: CortexModelAdapter;
}

export interface CreateFailoverCortexAdapterOptions {
  readonly adapters: readonly NamedCortexAdapter[];
  readonly cooldownMs?: number | undefined;
  readonly onFailover?:
    | ((event: {
        readonly fromProvider: LlmProviderId;
        readonly toProvider: LlmProviderId;
        readonly reason: string;
      }) => void)
    | undefined;
}

function shouldFailoverCortexError(err: unknown): boolean {
  if (err instanceof CortexAdapterError) {
    if (err.errorClass === 'security_boundary') {
      return false;
    }
    return (
      err.retryable ||
      err.safeCode === 'provider_timeout_or_abort' ||
      err.safeCode === 'provider_network_error' ||
      err.safeCode === 'provider_http_429' ||
      err.safeCode.startsWith('provider_http_5')
    );
  }
  return false;
}

/**
 * Multi-provider failover wrapper for Cortex (e.g., Groq <-> Gemini).
 * Places rate-limited / transient-failing providers into a bounded cooldown and
 * hands over automatically to the next configured provider.
 * Never fails over on `security_boundary` errors.
 */
export function createFailoverCortexAdapter(
  options: CreateFailoverCortexAdapterOptions,
): CortexModelAdapter {
  if (options.adapters.length === 0) {
    throw new Error('createFailoverCortexAdapter requires at least one adapter.');
  }
  const cooldownMs = Math.max(0, options.cooldownMs ?? 60_000);
  const cooldownUntil = new Map<LlmProviderId, number>();

  const orderedCandidates = (): NamedCortexAdapter[] => {
    const now = Date.now();
    const ready: NamedCortexAdapter[] = [];
    const cooling: NamedCortexAdapter[] = [];
    for (const item of options.adapters) {
      const until = cooldownUntil.get(item.id) ?? 0;
      if (until <= now) {
        ready.push(item);
      } else {
        cooling.push(item);
      }
    }
    // If all are cooling down, still try them in order so recovery is possible.
    return ready.length > 0 ? [...ready, ...cooling] : cooling;
  };

  const runWithFailover = async (
    invoke: (adapter: CortexModelAdapter) => Promise<CortexAgentCallResult>,
  ): Promise<CortexAgentCallResult> => {
    const candidates = orderedCandidates();
    let lastError: unknown;

    for (let i = 0; i < candidates.length; i += 1) {
      const current = candidates[i];
      if (current === undefined) continue;
      try {
        const res = await invoke(current.adapter);
        cooldownUntil.delete(current.id);
        return res;
      } catch (err) {
        lastError = err;
        const next = candidates[i + 1];
        if (!shouldFailoverCortexError(err) || next === undefined) {
          throw err;
        }
        if (cooldownMs > 0) {
          cooldownUntil.set(current.id, Date.now() + cooldownMs);
        }
        options.onFailover?.({
          fromProvider: current.id,
          toProvider: next.id,
          reason: err instanceof CortexAdapterError ? err.safeCode : 'transient_error',
        });
      }
    }

    throw lastError instanceof Error ? lastError : new Error('All Cortex providers failed.');
  };

  return {
    adapterId: `failover(${options.adapters.map((a) => a.id).join('->')})`,
    adapterVersion: '1.0.0',
    runClassifier: (ctx) => runWithFailover((a) => a.runClassifier(ctx)),
    runPolicyAnalyst: (ctx) => runWithFailover((a) => a.runPolicyAnalyst(ctx)),
    runRiskAssessor: (ctx) => runWithFailover((a) => a.runRiskAssessor(ctx)),
    runRemediation: (ctx) => runWithFailover((a) => a.runRemediation(ctx)),
  };
}
