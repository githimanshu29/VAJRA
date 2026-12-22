import { healthLiveResponseSchema, healthReadyResponseSchema } from '@vajra/shared-types';
import { getSentinelEnv } from '@/lib/env';
import { jsonNoStore } from '@/lib/sentinel';
import type { HealthStatusPayload } from '@/lib/ui-types';

export const dynamic = 'force-dynamic';

async function fetchJsonWithTimeout(url: string): Promise<Response | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, 3_000);
  try {
    return await fetch(url, { cache: 'no-store', signal: controller.signal });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function GET() {
  const env = getSentinelEnv();

  const [liveRes, readyRes] = await Promise.all([
    fetchJsonWithTimeout(`${env.baseUrl}/health/live`),
    fetchJsonWithTimeout(`${env.baseUrl}/health/ready`),
  ]);

  let live = false;
  let ready = false;
  let sentinelVersion: string | null = null;
  let checks: Record<string, { status: 'ok' | 'error' }> = {};

  if (liveRes?.ok) {
    const parsedLive = healthLiveResponseSchema.safeParse(await liveRes.json());
    if (parsedLive.success) {
      live = true;
      sentinelVersion = parsedLive.data.version;
    }
  }

  if (readyRes) {
    const parsedReady = healthReadyResponseSchema.safeParse(await readyRes.json());
    if (parsedReady.success) {
      ready = parsedReady.data.status === 'ready';
      sentinelVersion = sentinelVersion ?? parsedReady.data.version;
      checks = parsedReady.data.checks;
    }
  }

  const payload: HealthStatusPayload = {
    live,
    ready,
    configured: env.configured,
    // Public liveness probe never exposes internal upstream baseUrl or secret-setup paths.
    baseUrl: 'redacted',
    envLabel: env.envLabel,
    sentinelVersion,
    checks,
    message: !live ? 'Sentinel unavailable.' : !env.configured ? 'Gateway unconfigured.' : null,
  };

  return jsonNoStore(payload, 200);
}
