import { authorizeBffRequest } from '@/lib/auth';
import { parsePrometheusMetrics } from '@/lib/prometheus';
import { bffError, jsonNoStore, sentinelAuthorizedFetch } from '@/lib/sentinel';
import type { MetricsPayload } from '@/lib/ui-types';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const authz = authorizeBffRequest(req, { permission: 'metrics:read' });
  if (!authz.ok) return authz.response;

  const result = await sentinelAuthorizedFetch('/v1/metrics', { method: 'GET' });
  if (!result.ok) return result.response;

  if (!result.response.ok) {
    return bffError(
      result.response.status,
      'metrics_unavailable',
      'Failed to read Sentinel metrics.',
    );
  }

  const raw = await result.response.text();
  const payload: MetricsPayload = {
    raw,
    metrics: parsePrometheusMetrics(raw),
  };

  return jsonNoStore(payload, 200);
}
