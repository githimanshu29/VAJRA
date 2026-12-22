import { approvalPreviewResponseSchema, uuidParamSchema } from '@vajra/shared-types';
import { authorizeBffRequest } from '@/lib/auth';
import { bffError, jsonNoStore, sentinelAuthorizedFetch } from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function GET(req: Request, context: { params: Promise<{ requestId: string }> }) {
  const authz = authorizeBffRequest(req, { permission: 'approvals:read' });
  if (!authz.ok) return authz.response;

  const { requestId } = await context.params;
  const parsedId = uuidParamSchema.safeParse(requestId);
  if (!parsedId.success) {
    return bffError(400, 'invalid_request_id', 'Request ID must be a valid UUID.');
  }

  const result = await sentinelAuthorizedFetch(
    `/v1/approvals/${encodeURIComponent(parsedId.data)}/preview`,
    { method: 'GET' },
  );
  if (!result.ok) return result.response;

  const json: unknown = await result.response.json().catch(() => null);
  if (!result.response.ok) {
    return jsonNoStore(
      json ?? {
        error: { code: 'http_error', message: 'Failed to load approval preview.', requestId: null },
      },
      result.response.status,
    );
  }

  const validated = approvalPreviewResponseSchema.safeParse(json);
  if (!validated.success) {
    return bffError(502, 'invalid_sentinel_response', 'Approval preview failed schema validation.');
  }

  return jsonNoStore(validated.data, 200);
}
