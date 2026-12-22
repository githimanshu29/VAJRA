import { uuidParamSchema } from '@vajra/shared-types';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function POST(_req: Request, context: { params: Promise<{ id: string }> }) {
  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  const { id } = await context.params;
  const parsedId = uuidParamSchema.safeParse(id);
  if (!parsedId.success) {
    return bffError(400, 'invalid_request_id', 'Deletion job ID must be a valid UUID.');
  }

  try {
    const job = await setup.client.retryDeletionRequest(parsedId.data);
    return jsonNoStore(job, 200);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
