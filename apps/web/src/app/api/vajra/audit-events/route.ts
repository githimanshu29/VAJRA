import { auditEventsQuerySchema } from '@vajra/shared-types';
import { authorizeBffRequest } from '@/lib/auth';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const authz = authorizeBffRequest(req, { permission: 'audit:read' });
  if (!authz.ok) return authz.response;

  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  const url = new URL(req.url);
  const parsed = auditEventsQuerySchema.safeParse({
    limit: url.searchParams.get('limit') ?? undefined,
    cursor: url.searchParams.get('cursor') ?? undefined,
  });
  if (!parsed.success) {
    return bffError(400, 'invalid_query', 'Invalid audit pagination parameters.');
  }

  try {
    const data = await setup.client.listAuditEvents(parsed.data);
    return jsonNoStore(data, 200);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
