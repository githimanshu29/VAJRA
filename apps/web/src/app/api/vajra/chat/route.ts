import { inspectText } from '@vajra/pii-engine';
import {
  APPROVAL_TOKEN_HEADER,
  chatCompletionRequestSchema,
  formatSafeZodIssues,
  idempotencyKeySchema,
} from '@vajra/shared-types';
import { redactText } from '@vajra/vault';
import { isActionablePiiFinding, phase2PolicyEngine } from '@vajra/warden';
import { z } from 'zod';
import { authorizeBffRequest } from '@/lib/auth';
import { bffError, jsonNoStore, sentinelAuthorizedFetch } from '@/lib/sentinel';
import type { DeskPipelineResponse, SafeInspectionSummary } from '@/lib/ui-types';

export const dynamic = 'force-dynamic';

const deskBodySchema = z.strictObject({
  request: chatCompletionRequestSchema,
  idempotencyKey: z.string().optional(),
  approvalToken: z.string().min(1).max(4096).optional(),
});

function buildLocalInspection(
  request: z.infer<typeof chatCompletionRequestSchema>,
): SafeInspectionSummary {
  const firstUserMsg = request.messages.find((m) => m.role === 'user')?.content ?? '';
  const started = performance.now();
  const inspection = inspectText(firstUserMsg);
  const decision =
    phase2PolicyEngine.evaluateWithInspection !== undefined
      ? phase2PolicyEngine.evaluateWithInspection(request, [inspection])
      : phase2PolicyEngine.evaluate(request);
  const actionable = inspection.findings.filter(isActionablePiiFinding);
  const masked = redactText(firstUserMsg, actionable, 'mask');
  const elapsed = Math.round((performance.now() - started) * 100) / 100;

  return {
    engineVersion: inspection.engineVersion,
    obfuscationDetected: inspection.obfuscationDetected,
    originalLength: inspection.originalLength,
    findings: inspection.findings,
    localWardenBaseDecision: decision.baseDecision,
    localWardenDecision: decision.decision,
    localWardenRoute: decision.route,
    localRuleIds: decision.ruleIds,
    localReasonCode: decision.reasonCode,
    localInspectMs: elapsed,
    maskedPreview: masked.redactedText,
  };
}

export async function POST(req: Request) {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return bffError(400, 'malformed_json', 'Request payload is not valid JSON.');
  }

  const authz = authorizeBffRequest(req, {
    permission: 'chat:write',
    requireCsrf: true,
    body: raw,
  });
  if (!authz.ok) return authz.response;

  const parsed = deskBodySchema.safeParse(raw);
  if (!parsed.success) {
    return jsonNoStore(
      {
        error: {
          code: 'invalid_request',
          message: 'Desk request failed schema validation.',
          issues: formatSafeZodIssues(parsed.error),
          requestId: null,
        },
      },
      400,
    );
  }

  let validatedIdempotencyKey: string | undefined;
  if (parsed.data.idempotencyKey && parsed.data.idempotencyKey.trim().length > 0) {
    const k = idempotencyKeySchema.safeParse(parsed.data.idempotencyKey.trim());
    if (!k.success) {
      return bffError(
        400,
        'invalid_idempotency_key',
        'Idempotency key must be 1-128 chars of [A-Za-z0-9._:-].',
      );
    }
    validatedIdempotencyKey = k.data;
  }

  // Run real @vajra/pii-engine + @vajra/warden locally for privacy-safe acetate metadata.
  // Raw matched PII values are never stored, logged, or echoed separately.
  let localInspection: SafeInspectionSummary;
  try {
    localInspection = buildLocalInspection(parsed.data.request);
  } catch {
    return bffError(
      413,
      'inspection_error',
      'Prompt exceeded safe inspection bounds or could not be analyzed.',
    );
  }

  const startedAt = performance.now();
  const forwarded = await sentinelAuthorizedFetch('/v1/chat/completions', {
    method: 'POST',
    body: parsed.data.request,
    headers: {
      'idempotency-key': validatedIdempotencyKey,
      [APPROVAL_TOKEN_HEADER]: parsed.data.approvalToken,
    },
    timeoutMs: 30_000,
  });

  if (!forwarded.ok) {
    return forwarded.response;
  }

  const durationMs = Math.round((performance.now() - startedAt) * 100) / 100;
  const response = forwarded.response;
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = null;
  }

  const payload: DeskPipelineResponse = {
    ok: response.ok,
    httpStatus: response.status,
    durationMs,
    headers: {
      provider: response.headers.get('x-vajra-provider'),
      fallbackUsed: response.headers.get('x-vajra-provider-fallback') === 'true',
      providerPolicyVersion: response.headers.get('x-vajra-provider-policy-version'),
      inputRedacted: response.headers.get('x-vajra-input-redacted') === 'true',
      outputRedacted: response.headers.get('x-vajra-output-redacted') === 'true',
      decisionId: response.headers.get('x-vajra-decision-id'),
      requestId: response.headers.get('x-vajra-request-id') ?? response.headers.get('x-request-id'),
      traceId: response.headers.get('x-trace-id'),
      traceparent: response.headers.get('traceparent'),
      idempotencyReplayed: response.headers.get('x-idempotency-replayed') === 'true',
    },
    localInspection,
    body,
  };

  return jsonNoStore(payload, 200);
}
