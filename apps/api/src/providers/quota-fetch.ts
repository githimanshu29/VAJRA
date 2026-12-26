import type { GatewayQuotas } from '@vajra/database';
import type { LlmProviderId } from '@vajra/shared-types';

const MAX_PAUSE_MS = 3600000;
export function retryAfterMs(header: string | null, fallbackMs: number, now = Date.now()): number {
  const value = header?.trim();
  if (!value) return fallbackMs;
  const ms = /^\d+$/.test(value) ? Number(value) * 1000 : Date.parse(value) - now;
  return Number.isNaN(ms) || ms <= 0 ? fallbackMs : Math.min(MAX_PAUSE_MS, Math.ceil(ms));
}

// Placed below policy selection and shared by chat and agent adapters. Each attempt,
// including repairs and failover, must acquire a slot immediately before network I/O.
export function createQuotaFetch(
  provider: LlmProviderId,
  quotas: Pick<GatewayQuotas, 'takeProvider' | 'pauseProvider'>,
  cooldownMs: number,
  send: typeof fetch = fetch,
): typeof fetch {
  return async (url, init) => {
    init?.signal?.throwIfAborted();
    const delay = await quotas.takeProvider(provider);
    init?.signal?.throwIfAborted();
    if (delay > 0) {
      // Return a local rate-limit response through the adapters' normal failover path.
      return new Response(null, {
        status: 429,
        headers: { 'retry-after': String(Math.ceil(delay / 1000)), 'x-vajra-local-quota': '1' },
      });
    }
    const response = await send(url, { ...init, redirect: 'error' });
    if (response.status === 429) {
      const pause = retryAfterMs(response.headers.get('retry-after'), cooldownMs);
      if (pause > 0) {
        try {
          await quotas.pauseProvider(provider, pause);
        } catch (err) {
          await response.body?.cancel().catch(() => undefined);
          throw err;
        }
      }
    }
    return response;
  };
}
