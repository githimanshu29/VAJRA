import { authorizeSingleProvider, type ProviderPolicy } from '@vajra/shared-types';
import {
  CortexAdapterError,
  type CortexAgentCallResult,
  type CortexAdapterContext,
  type CortexModelAdapter,
} from './adapters.js';

export interface NamedCortexAdapter {
  readonly id: string;
  readonly adapter: CortexModelAdapter;
}

export interface CreateFailoverCortexAdapterOptions {
  readonly adapters: readonly NamedCortexAdapter[];
  /**
   * Optional authoritative tenant/application provider policy.
   * When provided (including `null`), every primary and fallback candidate MUST
   * pass authorization; unauthorized targets throw `security_boundary` with zero
   * outbound calls and zero failover.
   */
  readonly providerPolicy?: ProviderPolicy | null | undefined;
  readonly cooldownMs?: number | undefined;
  /** Optional shared cooldown state across policy-scoped per-request adapters. */
  readonly cooldownState?: Map<string, number> | undefined;
  readonly onFailover?:
    | ((event: {
        readonly fromProvider: string;
        readonly toProvider: string;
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
 * Wraps a single Cortex adapter with fail-closed tenant/application provider authorization.
 */
export function createAuthorizedCortexAdapter(
  providerId: string,
  adapter: CortexModelAdapter,
  policy: ProviderPolicy | null,
): CortexModelAdapter {
  const ensureAuthorized = (): void => {
    const authz = authorizeSingleProvider(policy, providerId, 'primary');
    if (!authz.ok) {
      throw new CortexAdapterError(
        'security_boundary',
        authz.error.code,
        authz.error.message,
        false,
      );
    }
  };

  return {
    adapterId: adapter.adapterId,
    adapterVersion: adapter.adapterVersion,
    runClassifier: async (ctx) => {
      ensureAuthorized();
      return adapter.runClassifier(ctx);
    },
    runPolicyAnalyst: async (ctx) => {
      ensureAuthorized();
      return adapter.runPolicyAnalyst(ctx);
    },
    runRiskAssessor: async (ctx) => {
      ensureAuthorized();
      return adapter.runRiskAssessor(ctx);
    },
    runRemediation: async (ctx) => {
      ensureAuthorized();
      return adapter.runRemediation(ctx);
    },
  };
}

/**
 * Multi-provider failover wrapper for Cortex (e.g., Groq <-> Gemini).
 * Places rate-limited / transient-failing providers into a bounded cooldown and
 * hands over automatically to the next configured AND policy-authorized provider.
 * Never fails over on `security_boundary` errors or unauthorized providers.
 */
export function createFailoverCortexAdapter(
  options: CreateFailoverCortexAdapterOptions,
): CortexModelAdapter {
  if (options.adapters.length === 0) {
    throw new Error('createFailoverCortexAdapter requires at least one adapter.');
  }
  const hasPolicyCheck = options.providerPolicy !== undefined;
  const policy = options.providerPolicy ?? null;
  const cooldownMs = Math.max(0, options.cooldownMs ?? 60_000);
  const cooldownUntil = options.cooldownState ?? new Map<string, number>();

  const authorizeCandidates = (): {
    readonly candidates: NamedCortexAdapter[];
    readonly primaryIds: Set<string>;
  } => {
    if (!hasPolicyCheck) {
      return {
        candidates: [...options.adapters],
        primaryIds: new Set(options.adapters.map((a) => a.id)),
      };
    }
    const authorizedPrimary = options.adapters.filter(
      (item) => authorizeSingleProvider(policy, item.id, 'primary').ok,
    );
    const primaryIds = new Set(authorizedPrimary.map((item) => item.id));
    const authorizedFallback = options.adapters.filter(
      (item) => !primaryIds.has(item.id) && authorizeSingleProvider(policy, item.id, 'fallback').ok,
    );
    const combined = [...authorizedPrimary, ...authorizedFallback];
    if (authorizedPrimary.length === 0 && combined.length === 0) {
      const probeId = options.adapters[0]?.id ?? 'unknown';
      const denied = authorizeSingleProvider(policy, probeId, 'primary');
      const code = denied.ok ? 'provider_not_allowed' : denied.error.code;
      const msg = denied.ok
        ? 'No configured Cortex provider is authorized by policy.'
        : denied.error.message;
      throw new CortexAdapterError('security_boundary', code, msg, false);
    }
    if (authorizedPrimary.length === 0) {
      // Never silently jump to a fallback provider when no primary provider is permitted.
      throw new CortexAdapterError(
        'security_boundary',
        'provider_not_allowed',
        'No primary Cortex provider is permitted by policy.',
        false,
      );
    }
    return { candidates: combined, primaryIds };
  };

  const orderedCandidates = (): {
    readonly candidates: NamedCortexAdapter[];
    readonly primaryIds: Set<string>;
  } => {
    const { candidates: eligible, primaryIds } = authorizeCandidates();
    const now = Date.now();
    const ready = eligible.filter((item) => (cooldownUntil.get(item.id) ?? 0) <= now);
    if (!ready.length)
      throw new CortexAdapterError(
        'execution_failure',
        'providers_cooling_down',
        'Cortex providers are cooling down.',
        false,
      );
    return { candidates: ready, primaryIds };
  };

  const runWithFailover = async (
    ctx: CortexAdapterContext,
    invoke: (adapter: CortexModelAdapter) => Promise<CortexAgentCallResult>,
  ): Promise<CortexAgentCallResult> => {
    const { candidates, primaryIds } = orderedCandidates();
    let lastError: unknown;

    for (let i = 0; i < candidates.length; i += 1) {
      const current = candidates[i];
      if (current === undefined) continue;
      if (hasPolicyCheck) {
        // Authorize using the candidate's true policy role (not shifted index after cooldown).
        const role = primaryIds.has(current.id) ? 'primary' : 'fallback';
        const authz = authorizeSingleProvider(policy, current.id, role);
        if (!authz.ok) {
          throw new CortexAdapterError(
            'security_boundary',
            authz.error.code,
            authz.error.message,
            false,
          );
        }
      }
      if (ctx.signal?.aborted || (i > 0 && ctx.reserveFallback?.() === false))
        throw new CortexAdapterError(
          'execution_failure',
          'dispatch_cancelled',
          'No remaining attempt budget.',
          false,
        );
      const previous = candidates[i - 1];
      if (previous)
        options.onFailover?.({
          fromProvider: previous.id,
          toProvider: current.id,
          reason: lastError instanceof CortexAdapterError ? lastError.safeCode : 'transient_error',
        });
      try {
        const res = await invoke(current.adapter);
        // A successful sibling must not erase a more recent rate limit.
        if ((cooldownUntil.get(current.id) ?? 0) <= Date.now()) cooldownUntil.delete(current.id);
        return res;
      } catch (err) {
        lastError = err;
        const next = candidates[i + 1];
        if (!shouldFailoverCortexError(err)) throw err;
        if (cooldownMs > 0) cooldownUntil.set(current.id, Date.now() + cooldownMs);
        if (!next) throw err;
        const nextRole = primaryIds.has(next.id) ? 'primary' : 'fallback';
        if (hasPolicyCheck && !authorizeSingleProvider(policy, next.id, nextRole).ok) {
          throw err;
        }
      }
    }

    throw lastError instanceof Error ? lastError : new Error('All Cortex providers failed.');
  };

  return {
    adapterId: `failover(${options.adapters.map((a) => a.id).join('->')})`,
    adapterVersion: '1.0.0',
    runClassifier: (ctx) => runWithFailover(ctx, (a) => a.runClassifier(ctx)),
    runPolicyAnalyst: (ctx) => runWithFailover(ctx, (a) => a.runPolicyAnalyst(ctx)),
    runRiskAssessor: (ctx) => runWithFailover(ctx, (a) => a.runRiskAssessor(ctx)),
    runRemediation: (ctx) => runWithFailover(ctx, (a) => a.runRemediation(ctx)),
  };
}
