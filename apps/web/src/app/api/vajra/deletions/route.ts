import { createDeletionRequestSchema, formatSafeZodIssues } from '@vajra/shared-types';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return bffError(400, 'malformed_json', 'Deletion request body is not valid JSON.');
  }

  const parsed = createDeletionRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return jsonNoStore(
      {
        error: {
          code: 'invalid_request',
          message: 'Deletion request failed schema validation.',
          issues: formatSafeZodIssues(parsed.error),
          requestId: null,
        },
      },
      400,
    );
  }

  try {
    const result = await setup.client.createDeletionRequest(parsed.data);
    return jsonNoStore(result, result.idempotentReplay ? 200 : 202);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
