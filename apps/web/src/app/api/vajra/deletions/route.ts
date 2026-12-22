import { createDeletionRequestSchema, formatSafeZodIssues } from '@vajra/shared-types';
import { auditDashboardEvent, authorizeBffRequest } from '@/lib/auth';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return bffError(400, 'malformed_json', 'Deletion request body is not valid JSON.');
  }

  const authz = authorizeBffRequest(req, {
    permission: 'deletions:write',
    requireCsrf: true,
    body: raw,
  });
  if (!authz.ok) return authz.response;

  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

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
    auditDashboardEvent({
      action: 'deletion_create',
      outcome: 'allow',
      path: '/api/vajra/deletions',
      userId: authz.session.sub,
      tenantId: authz.session.tenantId,
      role: authz.session.role,
    });
    return jsonNoStore(result, result.idempotentReplay ? 200 : 202);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
