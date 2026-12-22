import { authorizeBffRequest } from '@/lib/auth';
import { handleBffUnknownError, jsonNoStore, requireSentinelClient } from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const authz = authorizeBffRequest(req, { permission: 'providers:read' });
  if (!authz.ok) return authz.response;

  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  try {
    const data = await setup.client.listProviders();
    return jsonNoStore(data, 200);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
