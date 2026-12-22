import { uuidParamSchema } from '@vajra/shared-types';
import { authorizeBffRequest } from '@/lib/auth';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function GET(req: Request, context: { params: Promise<{ id: string }> }) {
  const authz = authorizeBffRequest(req, { permission: 'deletions:read' });
  if (!authz.ok) return authz.response;

  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  const { id } = await context.params;
  const parsedId = uuidParamSchema.safeParse(id);
  if (!parsedId.success) {
    return bffError(400, 'invalid_request_id', 'Deletion job ID must be a valid UUID.');
  }

  try {
    const job = await setup.client.getDeletionRequest(parsedId.data);
    return jsonNoStore(job, 200);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
