import { uuidParamSchema } from '@vajra/shared-types';
import { auditDashboardEvent, authorizeBffRequest } from '@/lib/auth';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function POST(req: Request, context: { params: Promise<{ id: string }> }) {
  const authz = authorizeBffRequest(req, { permission: 'deletions:write', requireCsrf: true });
  if (!authz.ok) return authz.response;

  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  const { id } = await context.params;
  const parsedId = uuidParamSchema.safeParse(id);
  if (!parsedId.success) {
    return bffError(400, 'invalid_request_id', 'Deletion job ID must be a valid UUID.');
  }

  try {
    const job = await setup.client.retryDeletionRequest(parsedId.data);
    auditDashboardEvent({
      action: 'deletion_retry',
      outcome: 'allow',
      path: '/api/vajra/deletions/[id]/retry',
      userId: authz.session.sub,
      tenantId: authz.session.tenantId,
      role: authz.session.role,
    });
    return jsonNoStore(job, 200);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
