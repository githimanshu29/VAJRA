import {
  approvalDecisionRequestSchema,
  approvalDecisionResponseSchema,
  formatSafeZodIssues,
  uuidParamSchema,
} from '@vajra/shared-types';
import { auditDashboardEvent, authorizeBffRequest } from '@/lib/auth';
import { bffError, jsonNoStore, sentinelAuthorizedFetch } from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function POST(req: Request, context: { params: Promise<{ requestId: string }> }) {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return bffError(400, 'malformed_json', 'Decision payload is not valid JSON.');
  }

  const authz = authorizeBffRequest(req, {
    permission: 'approvals:decide',
    requireCsrf: true,
    body: raw,
  });
  if (!authz.ok) return authz.response;

  const { requestId } = await context.params;
  const parsedId = uuidParamSchema.safeParse(requestId);
  if (!parsedId.success) {
    return bffError(400, 'invalid_request_id', 'Request ID must be a valid UUID.');
  }

  const parsedBody = approvalDecisionRequestSchema.safeParse(raw);
  if (!parsedBody.success) {
    return jsonNoStore(
      {
        error: {
          code: 'invalid_request',
          message: 'Decision payload failed validation.',
          issues: formatSafeZodIssues(parsedBody.error),
          requestId: null,
        },
      },
      400,
    );
  }

  const result = await sentinelAuthorizedFetch(
    `/v1/approvals/${encodeURIComponent(parsedId.data)}/decide`,
    { method: 'POST', body: parsedBody.data },
  );
  if (!result.ok) return result.response;

  const json: unknown = await result.response.json().catch(() => null);
  if (!result.response.ok) {
    return jsonNoStore(
      json ?? {
        error: { code: 'http_error', message: 'Approval decision failed.', requestId: null },
      },
      result.response.status,
    );
  }

  const validated = approvalDecisionResponseSchema.safeParse(json);
  if (!validated.success) {
    return bffError(
      502,
      'invalid_sentinel_response',
      'Approval decision failed schema validation.',
    );
  }

  auditDashboardEvent({
    action: `approval_${parsedBody.data.decision}`,
    outcome: 'allow',
    path: '/api/vajra/approvals/[requestId]/decide',
    userId: authz.session.sub,
    tenantId: authz.session.tenantId,
    role: authz.session.role,
  });
  return jsonNoStore(validated.data, 200);
}
