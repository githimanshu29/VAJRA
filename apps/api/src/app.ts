import crypto from 'node:crypto';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import type {
  ApiKeyLookupRepository,
  ApprovalTokenSigner,
  ApprovalTokenVerifier,
  VerifiedKeyCache,
} from '@vajra/auth';
import { generateApprovalNonce, hashApprovalNonce } from '@vajra/auth';
import {
  assertTestBypassAllowed,
  createTelemetryRecorder,
  resolveTraceContext,
  type ErrorReporter,
  type TelemetryRecorder,
} from '@vajra/config';
import {
  createAuthorizedCortexAdapter,
  createCortexToolGateway,
  createFailoverCortexAdapter,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
  type CortexToolHandlers,
  type CortexTracer,
  type NamedCortexAdapter,
} from '@vajra/cortex';
import {
  computeRequestFingerprint,
  deriveDataPrincipalRef,
  InvalidAuditCursorError,
  MIN_PRINCIPAL_REF_SECRET_BYTES,
  type GatewayQuotas,
  type ApprovalRepository,
  type ConsentRepository,
  type DeletionRepository,
  type GovernancePolicyAdminRepository,
  type GovernancePolicyReadRepository,
  type ProviderPolicyRepository,
  type SentinelRepository,
} from '@vajra/database';
import {
  verifyLedgerIntegrity,
  type ExternalAnchorSink,
  type LedgerRepository,
  type LedgerRootVerifier,
} from '@vajra/ledger';
import {
  DEFAULT_MAX_INSPECTION_CHARS,
  InspectionSizeLimitError,
  inspectChatMessages,
  inspectText,
  PII_ENGINE_VERSION,
  type PiiInspectionPool,
} from '@vajra/pii-engine';
import {
  APPROVAL_DIGEST_VERSION,
  APPROVAL_TOKEN_HEADER,
  approvalDecisionRequestSchema,
  auditEventsQuerySchema,
  chatCompletionRequestSchema,
  chatCompletionResponseSchema,
  createDeletionRequestSchema,
  formatSafeZodIssues,
  idempotencyKeySchema,
  ledgerEventsQuerySchema,
  LLM_PROVIDER_IDS,
  policyDecisionSchema,
  ProviderAuthorizationError,
  resolveAuthorizedProviderOrder,
  updateApplicationPurposesRequestSchema,
  upsertProviderPolicyRequestSchema,
  uuidParamSchema,
  type ApiErrorResponse,
  type ApprovalDecisionResponse,
  type ApprovalPreviewResponse,
  type ApprovalTokenClaims,
  type ChatMessage,
  type CortexBudget,
  type CortexConsentSummary,
  type DeletionRequestAcceptedResponse,
  type HealthLiveResponse,
  type HealthReadyResponse,
  type IdempotentReplayResponse,
  type LlmProvider,
  type PendingApprovalResponse,
  type PiiFinding,
  type ProviderExecutionAuditMeta,
  type ProviderPolicy,
  type ProvidersListResponse,
} from '@vajra/shared-types';
import {
  redactChatMessages,
  redactText,
  type RedactionMode,
  type VaultService,
} from '@vajra/vault';
import {
  evaluateOutputPolicy,
  isActionablePiiFinding,
  maxRestriction,
  phase2PolicyEngine,
  type PolicyEngine,
} from '@vajra/warden';
import { createApiKeyAuthMiddleware, createScopeGuard, getAuthContext } from './middleware/auth.js';
import {
  createApiKeyRateLimiter,
  createApiRateLimiter,
  createConcurrencyLimiter,
  createSharedQuotaLimiter,
  createTenantRateLimiter,
} from './middleware/limits.js';

export const SERVICE_NAME = 'vajra-sentinel';
export const SERVICE_VERSION = '0.1.0';

export type ReadinessCheck = () => Promise<boolean> | boolean;

export interface SentinelAuthOptions {
  readonly repository: ApiKeyLookupRepository;
  readonly cache?: VerifiedKeyCache | undefined;
}

export interface ChatRedactionTransformerInput {
  readonly messages: readonly ChatMessage[];
  readonly findingsByMessage: readonly (readonly PiiFinding[])[];
  readonly tenantId: string;
  readonly requestId: string;
}

export interface ChatRedactionTransformerResult {
  readonly messages: ChatMessage[];
  readonly redactedCount: number;
  readonly entityTypes: readonly string[];
}

export type ChatRedactionTransformer = (
  input: ChatRedactionTransformerInput,
) => Promise<ChatRedactionTransformerResult> | ChatRedactionTransformerResult;

export interface SentinelApprovalOptions {
  readonly repository: ApprovalRepository;
  readonly signer?: ApprovalTokenSigner | undefined;
  readonly verifier?: ApprovalTokenVerifier | undefined;
}

export interface SentinelCortexOptions {
  /** Single Cortex adapter (legacy/test path). Prefer `adapters` for multi-provider governance. */
  readonly adapter?: CortexModelAdapter | undefined;
  /** Provider ID identifier checked against tenant/app provider policy when using single `adapter`. */
  readonly providerId?: string | undefined;
  /**
   * Policy-governed multi-provider Cortex adapters (e.g., Groq <-> Gemini).
   * When supplied, Sentinel wraps them per request with the tenant/application's
   * authoritative `effectiveProviderPolicy` so failover NEVER crosses into an
   * unauthorized vendor.
   */
  readonly adapters?: readonly NamedCortexAdapter[] | undefined;
  readonly cooldownMs?: number | undefined;
  readonly onFailover?:
    | ((event: {
        readonly fromProvider: string;
        readonly toProvider: string;
        readonly reason: string;
      }) => void)
    | undefined;
  readonly tracer?: CortexTracer | undefined;
  readonly budget?: Partial<CortexBudget> | undefined;
  readonly searchLexicon?: CortexToolHandlers['searchLexicon'] | undefined;
  readonly toolHandlers?: CortexToolHandlers | undefined;
}

export interface SentinelLedgerOptions {
  readonly repository: LedgerRepository;
  readonly rootVerifier?: LedgerRootVerifier | undefined;
  readonly anchorSink?: ExternalAnchorSink | undefined;
}

export interface SentinelGovernanceOptions {
  /** Read-only repository safe under `app_runtime` FORCE RLS. */
  readonly readRepository?: GovernancePolicyReadRepository | undefined;
  /** Privileged writer repository backed strictly by `governance_admin` (never `app_runtime`). */
  readonly adminRepository?: GovernancePolicyAdminRepository | undefined;
}

export interface CreateAppOptions {
  readonly logger: Logger;
  readonly provider?: LlmProvider | undefined;
  /**
   * Authoritative tenant/application provider authorization policy repository.
   * Required (fail-closed 403) for authenticated requests and for any external
   * provider invocation. Only in-memory mock/unconfigured providers may execute
   * without a repository when `allowUnauthenticatedForTests: true`.
   */
  readonly providerPolicies?: ProviderPolicyRepository | undefined;
  readonly governance?: SentinelGovernanceOptions | undefined;
  readonly consentRepository?: ConsentRepository | undefined;
  readonly policyEngine?: PolicyEngine | undefined;
  readonly bodyLimit?: string | undefined;
  readonly trustProxy?: boolean | number | undefined;
  readonly readinessChecks?: Readonly<Record<string, ReadinessCheck>> | undefined;
  readonly auth?: SentinelAuthOptions | undefined;
  readonly repository?: SentinelRepository | undefined;
  readonly approvals?: SentinelApprovalOptions | undefined;
  readonly cortex?: SentinelCortexOptions | undefined;
  readonly ledger?: SentinelLedgerOptions | undefined;
  readonly deletions?: DeletionRepository | undefined;
  readonly telemetry?: TelemetryRecorder | undefined;
  readonly errorReporter?: ErrorReporter | undefined;
  readonly sharedQuotas?: Pick<GatewayQuotas, 'takeRequest'> | undefined;
  readonly rateLimitWindowMs?: number | undefined;
  readonly rateLimitMaxRequests?: number | undefined;
  readonly rateLimitTenantMaxRequests?: number | undefined;
  readonly rateLimitApiKeyMaxRequests?: number | undefined;
  readonly maxConcurrentRequests?: number | undefined;
  readonly maxInspectionChars?: number | undefined;
  readonly inspectionPool?: PiiInspectionPool | undefined;
  readonly redactionMode?: RedactionMode | undefined;
  readonly vault?: VaultService | undefined;
  /**
   * Server-side secret (>=32 bytes) used to derive tenant-scoped HMAC-SHA256
   * `data_principal_ref` pseudonyms. Requests supplying `metadata.dataPrincipalRef`
   * fail closed with 503 if this secret is unconfigured.
   */
  readonly principalRefSecret?: Buffer | undefined;
  /**
   * Optional override for redaction execution. Leave undefined for default Vault masking
   * (or tokenization when `redactionMode: 'tokenize'` and `vault` are provided).
   * Pass `null` in tests to verify fail-closed 503 when redaction is unavailable.
   */
  readonly redactionTransformer?: ChatRedactionTransformer | null | undefined;
  /**
   * Explicit test-only escape hatch for Phase 0 seam tests (e.g. EC-0001).
   * Permitted ONLY when BOTH `VAJRA_ENV === 'test'` and `NODE_ENV === 'test'`.
   * Read routes still require auth.
   */
  readonly allowUnauthenticatedForTests?: boolean | undefined;
  /** Optional explicit environment overrides for startup-guard tests. */
  readonly vajraEnv?: string | undefined;
  readonly nodeEnv?: string | undefined;
}

const TEST_SEAM_TENANT_ID = '00000000-0000-4000-8000-000000000000';
const TEST_SEAM_APPLICATION_ID = '00000000-0000-4000-8000-000000000001';

function isNonExternalTestProvider(providerId: string): boolean {
  return providerId === 'unconfigured' || providerId.startsWith('recording-mock');
}

/**
 * Default fail-closed provider used when no external LLM adapter is wired.
 * Prevents unintended outbound egress during Phase 0/1.
 */
export function createUnconfiguredProvider(): LlmProvider {
  return {
    providerId: 'unconfigured',
    complete(): Promise<never> {
      return Promise.reject(new Error('No LLM provider adapter is configured.'));
    },
  };
}

function getRequestId(res: Response): string {
  const value: unknown = res.locals['requestId'];
  return typeof value === 'string' ? value : crypto.randomUUID();
}

function getMatchedRouteTemplate(req: Request): string {
  const route: unknown = req.route;
  if (
    typeof route === 'object' &&
    route !== null &&
    'path' in route &&
    typeof route.path === 'string'
  ) {
    return `${req.baseUrl}${route.path}`;
  }
  return 'unmatched';
}

function isMalformedJsonError(err: unknown): boolean {
  return err instanceof SyntaxError && 'status' in err && err.status === 400;
}

function isPayloadTooLargeError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) {
    return false;
  }
  return (
    ('type' in err && err.type === 'entity.too.large') || ('status' in err && err.status === 413)
  );
}

export function createApp(options: CreateAppOptions): Express {
  if (options.allowUnauthenticatedForTests === true) {
    assertTestBypassAllowed(
      'vajraEnv' in options ? options.vajraEnv : process.env['VAJRA_ENV'],
      'nodeEnv' in options ? options.nodeEnv : process.env['NODE_ENV'],
    );
  }
  if (
    options.principalRefSecret !== undefined &&
    options.principalRefSecret.length < MIN_PRINCIPAL_REF_SECRET_BYTES
  ) {
    throw new Error('principalRefSecret must be at least 32 bytes.');
  }

  const app = express();
  const logger = options.logger;
  const provider = options.provider ?? createUnconfiguredProvider();
  const providerPolicies = options.providerPolicies;
  const governance = options.governance;
  const consentRepository = options.consentRepository;
  const policyEngine = options.policyEngine ?? phase2PolicyEngine;
  const bodyLimit = options.bodyLimit ?? '100kb';
  const readinessChecks = options.readinessChecks ?? {};
  const repository = options.repository;
  const approvals = options.approvals;
  const cortex = options.cortex;
  const cortexCooldownState = new Map<string, number>();
  const ledger = options.ledger;
  const deletions = options.deletions;
  const telemetry = options.telemetry ?? createTelemetryRecorder({ serviceName: SERVICE_NAME });
  const errorReporter = options.errorReporter;
  const principalRefSecret =
    options.principalRefSecret !== undefined ? Buffer.from(options.principalRefSecret) : undefined;
  const maxInspectionChars = options.maxInspectionChars ?? DEFAULT_MAX_INSPECTION_CHARS;
  const inspectionPool = options.inspectionPool;
  const authEnabled = options.auth !== undefined;
  const allowUnauthenticatedForTests = options.allowUnauthenticatedForTests === true;
  const redactionMode = options.redactionMode ?? 'mask';

  const defaultRedactionTransformer: ChatRedactionTransformer | null =
    options.redactionTransformer !== undefined
      ? options.redactionTransformer
      : redactionMode === 'tokenize'
        ? options.vault !== undefined
          ? async (input) => {
              const vault = options.vault;
              if (vault === undefined) {
                throw new Error('Vault service unavailable.');
              }
              const outMessages: ChatMessage[] = [];
              const types = new Set<string>();
              let redactedCount = 0;
              for (let i = 0; i < input.messages.length; i += 1) {
                const msg = input.messages[i];
                const findings = input.findingsByMessage[i] ?? [];
                if (msg === undefined) {
                  continue;
                }
                const applied = await vault.applyRedaction({
                  text: msg.content,
                  findings,
                  mode: 'tokenize',
                  tenantId: input.tenantId,
                  requestId: input.requestId,
                });
                outMessages.push({ role: msg.role, content: applied.redactedText });
                redactedCount += applied.records.length;
                for (const rec of applied.records) {
                  types.add(rec.entityType);
                }
              }
              return { messages: outMessages, redactedCount, entityTypes: [...types] };
            }
          : null
        : (input) => {
            const redacted = redactChatMessages(input.messages, input.findingsByMessage, 'mask');
            const types = new Set<string>();
            let redactedCount = 0;
            for (const item of redacted) {
              redactedCount += item.records.length;
              for (const rec of item.records) {
                types.add(rec.entityType);
              }
            }
            return {
              messages: redacted.map((item) => item.message),
              redactedCount,
              entityTypes: [...types],
            };
          };

  app.disable('x-powered-by');
  app.set('trust proxy', options.trustProxy ?? false);
  app.use(helmet());

  // Always assign a server-owned UUID request ID, propagate W3C traceparent, and log only
  // the matched route template (never raw URL paths or caller-supplied request IDs).
  app.use((req: Request, res: Response, next: NextFunction) => {
    const requestId = crypto.randomUUID();
    const traceCtx = resolveTraceContext(req.header('traceparent'));
    res.locals['requestId'] = requestId;
    res.locals['traceId'] = traceCtx.traceId;
    res.locals['spanId'] = traceCtx.spanId;
    res.locals['traceparent'] = traceCtx.traceparent;
    res.setHeader('x-request-id', requestId);
    res.setHeader('x-trace-id', traceCtx.traceId);
    res.setHeader('traceparent', traceCtx.traceparent);

    const startedAt = process.hrtime.bigint();
    res.on('finish', () => {
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      const auth = getAuthContext(res);
      const route = getMatchedRouteTemplate(req);
      const roundedDurationMs = Math.round(durationMs * 100) / 100;
      telemetry.recordSpan({
        name: `${req.method} ${route}`,
        traceId: traceCtx.traceId,
        spanId: traceCtx.spanId,
        durationMs: roundedDurationMs,
        status: res.statusCode >= 500 ? 'error' : 'ok',
        attributes: {
          'http.method': req.method,
          'http.route': route,
          'http.status_code': res.statusCode,
          'vajra.request_id': requestId,
          ...(auth !== undefined ? { 'vajra.tenant_id': auth.tenantId } : {}),
          ...(typeof res.locals['vajraRoute'] === 'string'
            ? { 'vajra.route': res.locals['vajraRoute'] }
            : {}),
          ...(typeof res.locals['vajraDecision'] === 'string'
            ? { 'vajra.decision': res.locals['vajraDecision'] }
            : {}),
          ...(typeof res.locals['vajraProvider'] === 'string'
            ? { 'vajra.provider': res.locals['vajraProvider'] }
            : {}),
          'vajra.detector_version': PII_ENGINE_VERSION,
        },
      });
      telemetry.recordRequestMetric({
        httpStatus: res.statusCode,
        route: typeof res.locals['vajraRoute'] === 'string' ? res.locals['vajraRoute'] : undefined,
        decision:
          typeof res.locals['vajraDecision'] === 'string' ? res.locals['vajraDecision'] : undefined,
        redacted: res.locals['vajraRedacted'] === true,
        providerFailed: res.locals['vajraProviderFailed'] === true,
        tokensUsed:
          typeof res.locals['vajraTokensUsed'] === 'number'
            ? res.locals['vajraTokensUsed']
            : undefined,
        durationMs: roundedDurationMs,
      });
      logger.info(
        {
          requestId,
          traceId: traceCtx.traceId,
          ...(auth !== undefined ? { tenantId: auth.tenantId, apiKeyId: auth.apiKeyId } : {}),
          method: req.method,
          route,
          statusCode: res.statusCode,
          durationMs: roundedDurationMs,
        },
        'http_request_completed',
      );
    });

    next();
  });

  app.use(express.json({ limit: bodyLimit, strict: true }));

  app.get('/health/live', (_req: Request, res: Response) => {
    const body: HealthLiveResponse = {
      status: 'live',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      timestamp: new Date().toISOString(),
    };
    res.status(200).json(body);
  });

  app.get('/health/ready', async (_req: Request, res: Response) => {
    const checks: Record<string, { status: 'ok' | 'error' }> = {};
    let allReady = true;

    for (const [name, check] of Object.entries(readinessChecks)) {
      try {
        const ok = await check();
        checks[name] = { status: ok ? 'ok' : 'error' };
        if (!ok) {
          allReady = false;
        }
      } catch {
        checks[name] = { status: 'error' };
        allReady = false;
      }
    }

    const body: HealthReadyResponse = {
      status: allReady ? 'ready' : 'not_ready',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      timestamp: new Date().toISOString(),
      checks,
    };
    res.status(allReady ? 200 : 503).json(body);
  });

  // Protect all /v1/* routes with bounded concurrency, rate limiting, and fail-closed auth.
  const concurrencyLimiter = createConcurrencyLimiter({
    maxConcurrent: options.maxConcurrentRequests,
    getRequestId,
  });
  const rateLimiter = createApiRateLimiter({
    windowMs: options.rateLimitWindowMs,
    maxRequests: options.rateLimitMaxRequests,
    getRequestId,
  });

  app.use('/v1', concurrencyLimiter, rateLimiter);

  if (options.auth !== undefined) {
    const tenantRateLimiter = createTenantRateLimiter({
      windowMs: options.rateLimitWindowMs,
      maxRequests: options.rateLimitTenantMaxRequests ?? options.rateLimitMaxRequests,
      getRequestId,
    });
    const apiKeyRateLimiter = createApiKeyRateLimiter({
      windowMs: options.rateLimitWindowMs,
      maxRequests: options.rateLimitApiKeyMaxRequests,
      getRequestId,
    });

    app.use(
      '/v1',
      createApiKeyAuthMiddleware({
        repository: options.auth.repository,
        cache: options.auth.cache,
        logger,
        getRequestId,
      }),
      ...(options.sharedQuotas
        ? [createSharedQuotaLimiter(options.sharedQuotas, getRequestId)]
        : [tenantRateLimiter, apiKeyRateLimiter]),
    );
  } else if (!allowUnauthenticatedForTests) {
    app.use('/v1', (_req: Request, res: Response) => {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_api_key',
          type: 'authentication_error',
          message: 'Valid API key credentials are required.',
          requestId: getRequestId(res),
        },
      };
      res.status(401).json(errorBody);
    });
  }

  const chatScopeMiddleware = authEnabled
    ? createScopeGuard(['chat:complete'], getRequestId)
    : (_req: Request, _res: Response, next: NextFunction) => {
        next();
      };

  const resolveEffectiveProviderPolicy = async (
    tenantId: string,
    applicationId: string,
    isAuthenticated: boolean,
  ): Promise<ProviderPolicy | null> => {
    if (providerPolicies !== undefined) {
      return providerPolicies.getProviderPolicy(tenantId, applicationId);
    }
    if (
      !isAuthenticated &&
      allowUnauthenticatedForTests &&
      isNonExternalTestProvider(provider.providerId)
    ) {
      return {
        tenantId,
        applicationId,
        allowedProviders: [provider.providerId],
        allowedFallbackProviders: [],
        policyVersion: 'test-seam-local-only-v1',
        enabled: true,
      };
    }
    return null;
  };

  app.get('/v1/providers', chatScopeMiddleware, async (_req: Request, res: Response) => {
    const requestId = getRequestId(res);
    const auth = getAuthContext(res);
    const tenantId = auth?.tenantId ?? TEST_SEAM_TENANT_ID;
    const applicationId = auth?.applicationId ?? TEST_SEAM_APPLICATION_ID;

    let policy: ProviderPolicy | null;
    try {
      policy = await resolveEffectiveProviderPolicy(tenantId, applicationId, auth !== undefined);
    } catch (err) {
      logger.error(
        { requestId, tenantId, errorName: err instanceof Error ? err.name : 'UnknownError' },
        'provider_policy_lookup_failed_closed',
      );
      res.status(503).json({
        error: {
          code: 'provider_policy_unavailable',
          type: 'service_unavailable',
          message: 'Provider policy service is unavailable.',
          requestId,
        },
      } satisfies ApiErrorResponse);
      return;
    }

    if (policy === null || !policy.enabled || policy.allowedProviders.length === 0) {
      res.status(403).json({
        error: {
          code:
            policy === null
              ? 'provider_policy_missing'
              : !policy.enabled
                ? 'provider_policy_disabled'
                : 'provider_not_allowed',
          type: 'authorization_error',
          message: 'No active provider policy permits provider access for this application.',
          requestId,
        },
      } satisfies ApiErrorResponse);
      return;
    }

    const baseList: ProvidersListResponse =
      provider.listProviders !== undefined
        ? provider.listProviders()
        : {
            defaultProvider: 'auto',
            providers: LLM_PROVIDER_IDS.map((id) => ({
              id,
              configured: false,
              model: null,
              status: 'unconfigured',
              cooldownUntil: null,
            })),
          };
    const permittedIds = new Set([...policy.allowedProviders, ...policy.allowedFallbackProviders]);
    const filteredProviders = baseList.providers.filter((item) => permittedIds.has(item.id));
    const safeDefault =
      baseList.defaultProvider === 'auto' ||
      policy.allowedProviders.includes(baseList.defaultProvider)
        ? baseList.defaultProvider
        : (policy.allowedProviders[0] ?? 'auto');

    res.status(200).json({
      defaultProvider: safeDefault,
      policyVersion: policy.policyVersion,
      providers: filteredProviders,
    } satisfies ProvidersListResponse);
  });

  app.post('/v1/chat/completions', chatScopeMiddleware, async (req: Request, res: Response) => {
    const requestId = getRequestId(res);
    const auth = getAuthContext(res);

    const rawIdempotencyKey = req.header('idempotency-key');
    let idempotencyKey: string | undefined;
    if (rawIdempotencyKey !== undefined) {
      const parsedKey = idempotencyKeySchema.safeParse(rawIdempotencyKey);
      if (!parsedKey.success) {
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'invalid_idempotency_key',
            type: 'invalid_request_error',
            message: 'Idempotency-Key header failed format validation.',
            requestId,
          },
        };
        res.status(400).json(errorBody);
        return;
      }
      idempotencyKey = parsedKey.data;
    }

    const parsedRequest = chatCompletionRequestSchema.safeParse(req.body);
    if (!parsedRequest.success) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_request',
          type: 'invalid_request_error',
          message: 'Request body failed schema validation.',
          requestId,
          issues: formatSafeZodIssues(parsedRequest.error),
        },
      };
      res.status(400).json(errorBody);
      return;
    }

    const requestedPurpose = parsedRequest.data.metadata?.purpose;
    if (
      auth !== undefined &&
      requestedPurpose !== undefined &&
      !auth.allowedPurposes.includes(requestedPurpose)
    ) {
      // Never log or echo raw caller-supplied purpose values (could carry PII).
      logger.info(
        {
          requestId,
          tenantId: auth.tenantId,
          applicationId: auth.applicationId,
          apiKeyId: auth.apiKeyId,
        },
        'purpose_rejected_unregistered',
      );
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'unregistered_purpose',
          type: 'authorization_error',
          message: 'Requested processing purpose is not registered for this application.',
          requestId,
        },
      };
      res.status(403).json(errorBody);
      return;
    }

    // Authoritative tenant/application provider governance (default-deny).
    // Caller metadata (`preferredProvider`, `allowProviderFallback`) may only narrow
    // selection within the registered policy; custom headers and model names never grant access.
    const policyTenantId = auth?.tenantId ?? TEST_SEAM_TENANT_ID;
    const policyAppId = auth?.applicationId ?? TEST_SEAM_APPLICATION_ID;
    let effectiveProviderPolicy: ProviderPolicy | null;
    try {
      effectiveProviderPolicy = await resolveEffectiveProviderPolicy(
        policyTenantId,
        policyAppId,
        auth !== undefined,
      );
    } catch (err) {
      logger.error(
        {
          requestId,
          tenantId: policyTenantId,
          applicationId: policyAppId,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'provider_policy_lookup_failed_closed',
      );
      res.status(503).json({
        error: {
          code: 'provider_policy_unavailable',
          type: 'service_unavailable',
          message: 'Provider policy service is unavailable; request blocked fail-closed.',
          requestId,
        },
      } satisfies ApiErrorResponse);
      return;
    }

    const configuredIds =
      provider.configuredProviderIds !== undefined
        ? provider.configuredProviderIds()
        : provider.providerId === 'unconfigured'
          ? undefined
          : [provider.providerId];
    const providerAuthz = resolveAuthorizedProviderOrder({
      policy: effectiveProviderPolicy,
      requestedProvider: parsedRequest.data.metadata?.preferredProvider,
      allowCallerFallback: parsedRequest.data.metadata?.allowProviderFallback,
      configuredProviders: configuredIds,
    });
    if (!providerAuthz.ok) {
      logger.info(
        {
          requestId,
          tenantId: policyTenantId,
          applicationId: policyAppId,
          requestedProvider: providerAuthz.requestedProvider,
          providerPolicyVersion: providerAuthz.providerPolicyVersion,
          reasonCode: providerAuthz.code,
        },
        'provider_authorization_denied',
      );
      res.status(providerAuthz.httpStatus).json({
        error: {
          code: providerAuthz.code,
          type: providerAuthz.httpStatus === 403 ? 'authorization_error' : 'service_unavailable',
          message: providerAuthz.message,
          requestId,
        },
      } satisfies ApiErrorResponse);
      return;
    }

    const requestHash = computeRequestFingerprint(parsedRequest.data);
    const rawApprovalToken = req.header(APPROVAL_TOKEN_HEADER);
    let verifiedApproval: ApprovalTokenClaims | undefined;
    if (rawApprovalToken !== undefined) {
      if (auth === undefined || repository === undefined || approvals?.verifier === undefined) {
        res.status(503).json({
          error: {
            code: 'approval_service_unavailable',
            type: 'service_unavailable',
            message: 'Approval verification service is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const verified = approvals.verifier.verify(rawApprovalToken);
      if (!verified.ok) {
        const isExpired = verified.reason === 'expired';
        logger.info(
          { requestId, tenantId: auth.tenantId, reason: verified.reason },
          'approval_token_rejected',
        );
        res.status(401).json({
          error: {
            code: isExpired ? 'approval_token_expired' : 'invalid_approval_token',
            type: 'authentication_error',
            message: isExpired ? 'Approval token has expired.' : 'Approval token is invalid.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const claims = verified.claims;
      if (claims.tenantId !== auth.tenantId || claims.applicationId !== auth.applicationId) {
        res.status(403).json({
          error: {
            code: 'invalid_approval_token',
            type: 'authorization_error',
            message: 'Approval token is not valid for this tenant or application.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      if (claims.payloadDigest !== requestHash) {
        res.status(409).json({
          error: {
            code: 'approval_payload_mismatch',
            type: 'conflict_error',
            message: 'Resubmitted payload digest does not match the approved request.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const originalPreview = await approvals.repository.getPendingApprovalPreview(
        auth.tenantId,
        claims.requestId,
      );
      if (
        originalPreview === null ||
        originalPreview.decisionId !== claims.decisionId ||
        originalPreview.applicationId !== auth.applicationId ||
        originalPreview.requestHash !== claims.payloadDigest ||
        originalPreview.status !== 'pending_approval' ||
        originalPreview.finalDecision !== 'REQUIRE_HUMAN_APPROVAL'
      ) {
        res.status(409).json({
          error: {
            code: 'approval_policy_stale',
            type: 'conflict_error',
            message: 'Original pending approval record is no longer valid.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      verifiedApproval = claims;
    }

    let dataPrincipalRef: string | undefined;
    const rawPrincipalRef = parsedRequest.data.metadata?.dataPrincipalRef;
    if (rawPrincipalRef !== undefined) {
      if (principalRefSecret === undefined) {
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'principal_ref_unavailable',
            type: 'service_unavailable',
            message: 'Principal pseudonymization key is not configured.',
            requestId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }
      dataPrincipalRef = deriveDataPrincipalRef(
        auth?.tenantId ?? '00000000-0000-4000-8000-000000000000',
        rawPrincipalRef,
        principalRefSecret,
      );
    }

    let persistedRequestId: string | undefined;
    if (repository !== undefined && auth !== undefined) {
      try {
        const began = await repository.beginChatRequest({
          tenantId: auth.tenantId,
          applicationId: auth.applicationId,
          apiKeyId: auth.apiKeyId,
          correlationId: requestId,
          idempotencyKey,
          requestHash,
          dataPrincipalRef,
          model: parsedRequest.data.model,
          purpose: parsedRequest.data.metadata?.purpose,
        });
        if (!began.created) {
          if (began.matched) {
            res.setHeader('x-idempotency-replayed', 'true');
            res.setHeader('x-vajra-request-id', began.existing.id);
            const replayBody: IdempotentReplayResponse = {
              idempotentReplay: true,
              request: began.existing,
            };
            res.status(200).json(replayBody);
            return;
          }
          const errorBody: ApiErrorResponse = {
            error: {
              code: 'idempotency_conflict',
              type: 'conflict_error',
              message:
                'A request with this Idempotency-Key already exists with a different payload.',
              requestId,
            },
          };
          res.status(409).json(errorBody);
          return;
        }
        persistedRequestId = began.requestId;
        res.setHeader('x-vajra-request-id', persistedRequestId);
      } catch (err) {
        logger.error(
          {
            requestId,
            tenantId: auth.tenantId,
            errorName: err instanceof Error ? err.name : 'UnknownError',
          },
          'request_persistence_failed_closed',
        );
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Request persistence failed; request was blocked fail-closed.',
            requestId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }
    }

    const safeFinalize = async (
      status: 'failed' | 'completed',
      httpStatus: number,
      eventType: string,
      outcome: string,
      policyVersion?: string,
      metadata?: Readonly<Record<string, unknown>>,
    ): Promise<boolean> => {
      if (repository === undefined || auth === undefined || persistedRequestId === undefined) {
        return true;
      }
      try {
        await repository.finalizeRequestOutcome({
          tenantId: auth.tenantId,
          requestId: persistedRequestId,
          correlationId: requestId,
          apiKeyId: auth.apiKeyId,
          status,
          httpStatus,
          eventType,
          outcome,
          policyVersion,
          metadata,
        });
        return true;
      } catch (err) {
        logger.error(
          {
            requestId,
            tenantId: auth.tenantId,
            errorName: err instanceof Error ? err.name : 'UnknownError',
          },
          'outcome_persistence_failed',
        );
        return false;
      }
    };

    // Original-preserving PII inspection (no raw PII values returned or logged).
    // Reject oversized payloads with HTTP 413; fail closed with 503 if worker pool saturates/fails.
    let totalMessageChars = 0;
    for (const message of parsedRequest.data.messages) {
      totalMessageChars += message.content.length;
    }
    if (totalMessageChars > maxInspectionChars) {
      await safeFinalize('failed', 413, 'inspection.size_limit', 'rejected');
      res.status(413).json({
        error: {
          code: 'payload_too_large',
          type: 'invalid_request_error',
          message: 'Request content exceeds maximum allowed inspection size.',
          requestId,
        },
      } satisfies ApiErrorResponse);
      return;
    }

    let messageInspections: ReturnType<typeof inspectChatMessages>;
    try {
      messageInspections =
        inspectionPool !== undefined
          ? await inspectionPool.inspectMessages(parsedRequest.data.messages)
          : inspectChatMessages(parsedRequest.data.messages, { maxInspectionChars });
    } catch (err) {
      if (err instanceof InspectionSizeLimitError) {
        await safeFinalize('failed', 413, 'inspection.size_limit', 'rejected');
        res.status(413).json({
          error: {
            code: 'payload_too_large',
            type: 'invalid_request_error',
            message: 'Request content exceeds maximum allowed inspection size.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      logger.error(
        {
          requestId,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'pii_inspection_failed_closed',
      );
      await safeFinalize('failed', 503, 'inspection.unavailable', 'error');
      res.status(503).json({
        error: {
          code: 'inspection_unavailable',
          type: 'service_unavailable',
          message: 'PII inspection service is unavailable; request was blocked fail-closed.',
          requestId,
        },
      } satisfies ApiErrorResponse);
      return;
    }
    const inspectionResults = messageInspections.map((entry) => entry.result);

    // Deterministic Warden gate — fail closed on exception or invalid decision schema.
    let decisionResult: ReturnType<typeof policyDecisionSchema.safeParse>;
    try {
      const evaluated =
        policyEngine.evaluateWithInspection !== undefined
          ? policyEngine.evaluateWithInspection(parsedRequest.data, inspectionResults)
          : policyEngine.evaluate(parsedRequest.data);
      decisionResult = policyDecisionSchema.safeParse(evaluated);
    } catch (err) {
      logger.error(
        {
          requestId,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'warden_evaluation_failed_closed',
      );
      await safeFinalize('failed', 503, 'warden.evaluation_error', 'error');
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'policy_engine_unavailable',
          type: 'service_unavailable',
          message: 'Policy evaluation failed; request was blocked fail-closed.',
          requestId,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    if (!decisionResult.success) {
      logger.error({ requestId }, 'warden_invalid_decision_failed_closed');
      await safeFinalize('failed', 503, 'warden.invalid_decision', 'error');
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'invalid_policy_decision',
          type: 'service_unavailable',
          message: 'Policy engine returned an invalid decision; request was blocked fail-closed.',
          requestId,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    let decision = decisionResult.data;
    res.locals['vajraRoute'] = decision.route;
    res.locals['vajraDecision'] = decision.decision;
    res.setHeader('x-vajra-decision-id', decision.decisionId);

    // Optional Phase 4 Cortex enrichment strictly for `agentic_analysis` requests.
    // Monotonic invariant: Cortex may ONLY tighten `decision.decision`, never relax it.
    if (
      cortex !== undefined &&
      decision.route === 'agentic_analysis' &&
      decision.decision !== 'BLOCK'
    ) {
      const tenantIdForCortex = auth?.tenantId ?? '00000000-0000-4000-8000-000000000000';
      const cortexRequestId = persistedRequestId ?? requestId;
      let resolvedConsentSummary: CortexConsentSummary | undefined;
      let consentLookupFailed = false;
      if (
        consentRepository !== undefined &&
        dataPrincipalRef !== undefined &&
        requestedPurpose !== undefined
      ) {
        try {
          resolvedConsentSummary = await consentRepository.lookupConsentSummary({
            tenantId: tenantIdForCortex,
            dataPrincipalRef,
            purpose: requestedPurpose,
          });
        } catch (err) {
          consentLookupFailed = true;
          logger.error(
            {
              requestId,
              tenantId: tenantIdForCortex,
              errorName: err instanceof Error ? err.name : 'UnknownError',
            },
            'consent_lookup_failed_closed',
          );
          resolvedConsentSummary = {
            hasActiveConsent: false,
            consentStatus: 'missing',
            purpose: requestedPurpose,
            source: 'structured_db',
          };
        }
      }
      const sanitizedState = sanitizeCortexState({
        tenantId: tenantIdForCortex,
        requestId: cortexRequestId,
        request: parsedRequest.data,
        dataPrincipalRef: dataPrincipalRef ?? null,
        inspections: inspectionResults,
        decision,
        ...(resolvedConsentSummary !== undefined ? { consentSummary: resolvedConsentSummary } : {}),
      });
      if (consentLookupFailed) {
        const escalated = maxRestriction(decision.decision, ['REQUIRE_HUMAN_APPROVAL']);
        decision = {
          ...decision,
          decision: escalated,
          ruleIds: decision.ruleIds.includes('VAJRA-P4-CONSENT-FAILCLOSED-001')
            ? decision.ruleIds
            : [...decision.ruleIds, 'VAJRA-P4-CONSENT-FAILCLOSED-001'],
          reasonCode: 'consent_lookup_unavailable',
        };
      }
      if (!consentLookupFailed) {
        const defaultHandlers: CortexToolHandlers = {
          searchLexicon: cortex.searchLexicon ?? (() => Promise.resolve([])),
          // All agents see the same scoped consent snapshot, including during a repository outage.
          lookupConsent: () => Promise.resolve(sanitizedState.consentSummary),
        };
        const toolGateway = createCortexToolGateway({
          tenantId: tenantIdForCortex,
          jurisdiction: sanitizedState.jurisdiction,
          dataPrincipalRef: sanitizedState.dataPrincipalRef,
          registeredPurpose: sanitizedState.registeredPurpose,
          policyVersion: decision.policyVersion,
          activeRuleIds: decision.ruleIds,
          maxToolCalls: cortex.budget?.maxToolCalls ?? 6,
          handlers: cortex.toolHandlers ?? defaultHandlers,
        });

        try {
          // Apply the caller's narrower choice to contextual analysis as well as chat.
          const cortexPolicy: ProviderPolicy | null =
            effectiveProviderPolicy === null
              ? null
              : {
                  ...effectiveProviderPolicy,
                  allowedProviders: [providerAuthz.selectedProvider],
                  allowedFallbackProviders: [...providerAuthz.allowedFallbackProviders],
                };
          const guardedCortexAdapter =
            cortex.adapters !== undefined && cortex.adapters.length > 0
              ? createFailoverCortexAdapter({
                  adapters: [...cortex.adapters].sort(
                    (a, b) =>
                      providerAuthz.authorizedOrder.indexOf(a.id) -
                      providerAuthz.authorizedOrder.indexOf(b.id),
                  ),
                  providerPolicy: cortexPolicy,
                  cooldownMs: cortex.cooldownMs,
                  cooldownState: cortexCooldownState,
                  onFailover: cortex.onFailover,
                })
              : cortex.adapter !== undefined
                ? cortex.providerId !== undefined
                  ? createAuthorizedCortexAdapter(cortex.providerId, cortex.adapter, cortexPolicy)
                  : cortex.adapter
                : (() => {
                    throw new Error('No Cortex adapter configured.');
                  })();
          const cortexResult = await runCortexEvaluation({
            enforceLocalFloor: true,
            state: sanitizedState,
            adapter: guardedCortexAdapter,
            toolGateway,
            budget: cortex.budget,
          });
          const tightened = maxRestriction(decision.decision, [cortexResult.finalDecision]);
          const nextRuleIds = [...decision.ruleIds];
          if (
            cortexResult.failedClosed &&
            !nextRuleIds.includes('VAJRA-P4-CORTEX-FAILCLOSED-001')
          ) {
            nextRuleIds.push('VAJRA-P4-CORTEX-FAILCLOSED-001');
          } else if (
            tightened !== decision.decision &&
            !nextRuleIds.includes('VAJRA-P4-CORTEX-TIGHTENED-001')
          ) {
            nextRuleIds.push(
              cortexResult.stepsUsed === 0
                ? 'VAJRA-P4-LOCAL-RISK-001'
                : 'VAJRA-P4-CORTEX-TIGHTENED-001',
            );
          }
          decision = {
            ...decision,
            decision: tightened,
            ruleIds: nextRuleIds,
            reasonCode:
              tightened !== decision.decision
                ? cortexResult.failureReason !== null
                  ? `cortex_fail_closed_${cortexResult.failureReason}`
                  : cortexResult.stepsUsed === 0
                    ? 'local_context_block'
                    : 'cortex_tightened_decision'
                : decision.reasonCode,
          };
          await cortex.tracer?.recordRun({
            runName: 'sentinel.cortex.evaluate',
            threadId: cortexResult.threadId,
            inputs: {
              baseDecision: sanitizedState.baseDecision,
              entityTypes: [...new Set(sanitizedState.findingSummaries.map((f) => f.entityType))],
              obfuscationDetected: sanitizedState.obfuscationDetected,
              policyVersion: decision.policyVersion,
            },
            outputs: {
              finalDecision: decision.decision,
              failedClosed: cortexResult.failedClosed,
              failureReason: cortexResult.failureReason,
              verifiedCitationCount: cortexResult.verifiedCitationCount,
            },
            durationMs: cortexResult.durationMs,
            metadata: {
              adapterId: cortexResult.adapterId,
              adapterVersion: cortexResult.adapterVersion,
              stepsUsed: cortexResult.stepsUsed,
              toolCallsUsed: cortexResult.toolCallsUsed,
              tokensUsed: cortexResult.tokensUsed,
              inputTokens: cortexResult.inputTokens,
              outputTokens: cortexResult.outputTokens,
              modelCallsUsed: cortexResult.modelCallsUsed,
              costUsd: cortexResult.costUsd,
              retriesUsed: cortexResult.retriesUsed,
            },
          });
        } catch (err) {
          logger.error(
            {
              requestId,
              decisionId: decision.decisionId,
              errorName: err instanceof Error ? err.name : 'UnknownError',
            },
            'cortex_evaluation_failed_closed',
          );
          const escalated = maxRestriction(decision.decision, ['REQUIRE_HUMAN_APPROVAL']);
          decision = {
            ...decision,
            decision: escalated,
            ruleIds: decision.ruleIds.includes('VAJRA-P4-CORTEX-FAILCLOSED-001')
              ? decision.ruleIds
              : [...decision.ruleIds, 'VAJRA-P4-CORTEX-FAILCLOSED-001'],
            reasonCode: 'cortex_fail_closed_exception',
          };
        }
      }
    }

    res.locals['vajraDecision'] = decision.decision;
    const safeRecordDecision = async (
      status: 'processing' | 'blocked' | 'pending_approval' | 'failed',
      httpStatus?: number,
      completed?: boolean,
    ): Promise<boolean> => {
      if (repository === undefined || auth === undefined || persistedRequestId === undefined) {
        return true;
      }
      try {
        await repository.recordDecision({
          tenantId: auth.tenantId,
          requestId: persistedRequestId,
          correlationId: requestId,
          apiKeyId: auth.apiKeyId,
          decisionId: decision.decisionId,
          baseDecision: decision.baseDecision,
          finalDecision: decision.decision,
          route: decision.route,
          policyVersion: decision.policyVersion,
          reasonCode: decision.reasonCode,
          ruleIds: decision.ruleIds,
          status,
          httpStatus,
          completed,
        });
        return true;
      } catch (err) {
        logger.error(
          {
            requestId,
            tenantId: auth.tenantId,
            decisionId: decision.decisionId,
            errorName: err instanceof Error ? err.name : 'UnknownError',
          },
          'decision_persistence_failed',
        );
        return false;
      }
    };

    logger.info(
      {
        requestId,
        ...(auth !== undefined ? { tenantId: auth.tenantId } : {}),
        decisionId: decision.decisionId,
        decision: decision.decision,
        route: decision.route,
        policyVersion: decision.policyVersion,
        reasonCode: decision.reasonCode,
        ruleIds: decision.ruleIds,
      },
      'warden_decision_recorded',
    );

    const safeAppendLedger = async (
      eventType: string,
      outcome: string,
      policyVersion: string,
      metadata?: Readonly<Record<string, unknown>>,
    ): Promise<boolean> => {
      if (ledger === undefined || auth === undefined) {
        return true;
      }
      try {
        await ledger.repository.appendEvent({
          tenantId: auth.tenantId,
          requestId: persistedRequestId ?? null,
          correlationId: requestId,
          traceId: typeof res.locals['traceId'] === 'string' ? res.locals['traceId'] : null,
          eventType,
          outcome,
          actorType: 'api_key',
          actorId: auth.apiKeyId,
          policyVersion,
          detectorVersion: PII_ENGINE_VERSION,
          routerVersion: decision.route,
          agentVersion:
            cortex !== undefined
              ? (cortex.adapter?.adapterVersion ??
                (cortex.adapters !== undefined && cortex.adapters.length > 0
                  ? 'failover-1.0.0'
                  : null))
              : null,
          metadata,
        });
        return true;
      } catch (err) {
        logger.error(
          {
            requestId,
            tenantId: auth.tenantId,
            errorName: err instanceof Error ? err.name : 'UnknownError',
          },
          'ledger_append_failed_closed',
        );
        return false;
      }
    };

    if (decision.decision === 'BLOCK') {
      const persisted = await safeRecordDecision('blocked', 403, true);
      const ledgerOk = await safeAppendLedger('warden.blocked', 'BLOCK', decision.policyVersion, {
        decisionId: decision.decisionId,
        reasonCode: decision.reasonCode,
        ruleIds: decision.ruleIds,
      });
      if (!persisted || !ledgerOk) {
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Decision persistence failed; request was blocked fail-closed.',
            requestId,
            decisionId: decision.decisionId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'policy_blocked',
          type: 'policy_violation',
          message: 'Request blocked by deterministic policy engine.',
          requestId,
          decisionId: decision.decisionId,
          ruleIds: decision.ruleIds,
        },
      };
      res.status(403).json(errorBody);
      return;
    }

    if (verifiedApproval !== undefined) {
      if (decision.policyVersion !== verifiedApproval.policyVersion) {
        await safeRecordDecision('failed', 409, true);
        res.status(409).json({
          error: {
            code: 'approval_policy_stale',
            type: 'conflict_error',
            message: 'Policy version changed after approval; a fresh review is required.',
            requestId,
            decisionId: decision.decisionId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (
        decision.decision === 'REQUIRE_HUMAN_APPROVAL' &&
        !decision.ruleIds.every((ruleId) => verifiedApproval.approvedRuleIds.includes(ruleId))
      ) {
        if (auth !== undefined && approvals?.repository.isApprovalGrantConsumable !== undefined) {
          const stillConsumable = await approvals.repository.isApprovalGrantConsumable({
            tenantId: auth.tenantId,
            approvalId: verifiedApproval.approvalId,
            nonceHash: hashApprovalNonce(verifiedApproval.nonce),
          });
          if (!stillConsumable) {
            await safeRecordDecision('failed', 409, true);
            res.status(409).json({
              error: {
                code: 'approval_token_replayed',
                type: 'conflict_error',
                message: 'Approval token has already been used, expired, or revoked.',
                requestId,
                decisionId: decision.decisionId,
              },
            } satisfies ApiErrorResponse);
            return;
          }
        }
        await safeRecordDecision('failed', 409, true);
        res.status(409).json({
          error: {
            code: 'approval_insufficient',
            type: 'conflict_error',
            message: 'Approval token does not cover all current review rules.',
            requestId,
            decisionId: decision.decisionId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      if (auth === undefined || approvals === undefined || persistedRequestId === undefined) {
        res.status(503).json({
          error: {
            code: 'approval_service_unavailable',
            type: 'service_unavailable',
            message: 'Approval consumption service is unavailable.',
            requestId,
            decisionId: decision.decisionId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const consumed = await approvals.repository.consumeApprovalGrantAtomic({
        tenantId: auth.tenantId,
        approvalId: verifiedApproval.approvalId,
        nonceHash: hashApprovalNonce(verifiedApproval.nonce),
        consumedByRequestId: persistedRequestId,
      });
      if (!consumed) {
        await safeRecordDecision('failed', 409, true);
        res.status(409).json({
          error: {
            code: 'approval_token_replayed',
            type: 'conflict_error',
            message: 'Approval token has already been used, expired, or revoked.',
            requestId,
            decisionId: decision.decisionId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      logger.info(
        {
          requestId,
          tenantId: auth.tenantId,
          decisionId: decision.decisionId,
          approvalId: verifiedApproval.approvalId,
          approverId: verifiedApproval.approverId,
        },
        'approval_token_consumed',
      );
    } else if (decision.decision === 'REQUIRE_HUMAN_APPROVAL') {
      const persisted = await safeRecordDecision('pending_approval', 202, false);
      const ledgerOk = await safeAppendLedger(
        'warden.pending_approval',
        'REQUIRE_HUMAN_APPROVAL',
        decision.policyVersion,
        {
          decisionId: decision.decisionId,
          reasonCode: decision.reasonCode,
          ruleIds: decision.ruleIds,
        },
      );
      if (!persisted || !ledgerOk) {
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Decision persistence failed; approval request could not be recorded.',
            requestId,
            decisionId: decision.decisionId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }
      const body: PendingApprovalResponse = {
        status: 'pending_approval',
        requestId,
        decisionId: decision.decisionId,
        ruleIds: decision.ruleIds,
        message: 'Request requires human approval before provider egress.',
      };
      res.status(202).json(body);
      return;
    }

    // Strip caller-supplied internal metadata before crossing the provider boundary.
    const { metadata: _internalMetadata, ...rawProviderPayload } = parsedRequest.data;
    let outboundPayload = rawProviderPayload;
    const hasActionableInputPii = inspectionResults.some((entry) =>
      entry.findings.some(isActionablePiiFinding),
    );
    const shouldRedactInput =
      decision.decision === 'ALLOW_REDACTED' ||
      (verifiedApproval !== undefined && hasActionableInputPii);

    if (shouldRedactInput) {
      if (defaultRedactionTransformer === null) {
        const persisted = await safeRecordDecision('failed', 503, true);
        if (!persisted) {
          res.status(503).json({
            error: {
              code: 'persistence_unavailable',
              type: 'service_unavailable',
              message: 'Decision persistence failed; request was blocked fail-closed.',
              requestId,
              decisionId: decision.decisionId,
            },
          } satisfies ApiErrorResponse);
          return;
        }
        res.status(503).json({
          error: {
            code: 'redaction_unavailable',
            type: 'service_unavailable',
            message: 'Redaction transformer is not configured; request was blocked fail-closed.',
            requestId,
            decisionId: decision.decisionId,
            ruleIds: decision.ruleIds,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      try {
        const findingsByMessage = inspectionResults.map((entry) =>
          entry.findings.filter(isActionablePiiFinding),
        );
        const transformed = await defaultRedactionTransformer({
          messages: rawProviderPayload.messages,
          findingsByMessage,
          tenantId: auth?.tenantId ?? '00000000-0000-4000-8000-000000000000',
          requestId: persistedRequestId ?? requestId,
        });
        outboundPayload = {
          ...rawProviderPayload,
          messages: transformed.messages,
        };
        logger.info(
          {
            requestId,
            ...(auth !== undefined ? { tenantId: auth.tenantId } : {}),
            decisionId: decision.decisionId,
            redactedCount: transformed.redactedCount,
            entityTypes: transformed.entityTypes,
            redactionMode,
          },
          'vault_input_redacted',
        );
      } catch (err) {
        logger.error(
          {
            requestId,
            decisionId: decision.decisionId,
            errorName: err instanceof Error ? err.name : 'UnknownError',
          },
          'vault_redaction_failed_closed',
        );
        await safeRecordDecision('failed', 503, true);
        res.status(503).json({
          error: {
            code: 'redaction_failed',
            type: 'service_unavailable',
            message: 'Redaction failed; request was blocked fail-closed.',
            requestId,
            decisionId: decision.decisionId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
    }

    // Mandatory independent egress re-scan gate on EVERY outbound provider request
    // (both ALLOW_UNMODIFIED and ALLOW_REDACTED). Catches failed redaction, unsafe
    // transformer mutations, or buggy policy bypasses; cannot catch identifiers
    // missed by the detector on both passes.
    try {
      const egressInspections =
        inspectionPool !== undefined
          ? await inspectionPool.inspectMessages(outboundPayload.messages)
          : inspectChatMessages(outboundPayload.messages, { maxInspectionChars });
      const residualEntityTypes = new Set<string>();
      let failedMessageCount = 0;
      let hasObfuscationWithFinding = false;

      for (const entry of egressInspections) {
        const actionable = entry.result.findings.filter(isActionablePiiFinding);
        const obfuscatedFinding =
          entry.result.obfuscationDetected && entry.result.findings.length > 0;
        if (actionable.length > 0 || obfuscatedFinding) {
          failedMessageCount += 1;
          if (obfuscatedFinding) {
            hasObfuscationWithFinding = true;
          }
          for (const finding of actionable) {
            residualEntityTypes.add(finding.entityType);
          }
        }
      }

      if (failedMessageCount > 0) {
        logger.error(
          {
            requestId,
            ...(auth !== undefined ? { tenantId: auth.tenantId } : {}),
            decisionId: decision.decisionId,
            decision: decision.decision,
            failedMessageCount,
            entityTypes: [...residualEntityTypes],
            hasObfuscationWithFinding,
          },
          'egress_verification_failed_closed',
        );
        const persisted = await safeRecordDecision('failed', 503, true);
        if (!persisted) {
          res.status(503).json({
            error: {
              code: 'persistence_unavailable',
              type: 'service_unavailable',
              message: 'Decision persistence failed; request was blocked fail-closed.',
              requestId,
              decisionId: decision.decisionId,
            },
          } satisfies ApiErrorResponse);
          return;
        }
        res.status(503).json({
          error: {
            code: 'egress_verification_failed',
            type: 'policy_violation',
            message: 'Outbound payload failed final egress verification and was blocked.',
            requestId,
            decisionId: decision.decisionId,
            ruleIds: ['VAJRA-P3-EGRESS-VERIFY-001'],
          },
        } satisfies ApiErrorResponse);
        return;
      }
    } catch (err) {
      logger.error(
        {
          requestId,
          ...(auth !== undefined ? { tenantId: auth.tenantId } : {}),
          decisionId: decision.decisionId,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'egress_verification_error_failed_closed',
      );
      await safeRecordDecision('failed', 503, true);
      res.status(503).json({
        error: {
          code: 'egress_verification_unavailable',
          type: 'service_unavailable',
          message: 'Final egress verification failed; request was blocked fail-closed.',
          requestId,
          decisionId: decision.decisionId,
        },
      } satisfies ApiErrorResponse);
      return;
    }

    if (shouldRedactInput) {
      res.locals['vajraRedacted'] = true;
      res.setHeader('x-vajra-input-redacted', 'true');
    }

    // Persist decision BEFORE outbound provider egress; fail closed if audit write fails.
    const decisionPersisted = await safeRecordDecision('processing');
    if (!decisionPersisted) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'persistence_unavailable',
          type: 'service_unavailable',
          message: 'Decision persistence failed; request was blocked fail-closed.',
          requestId,
          decisionId: decision.decisionId,
        },
      };
      res.status(503).json(errorBody);
      return;
    }

    let providerAuditMeta: ProviderExecutionAuditMeta = {
      requestedProvider: providerAuthz.requestedProvider,
      selectedProvider: providerAuthz.selectedProvider,
      actualProvider: null,
      fallbackUsed: false,
      attemptedProviders: [],
      providerPolicyVersion: providerAuthz.providerPolicyVersion,
    };

    try {
      const rawProviderResponse = await provider.complete({
        requestId,
        decisionId: decision.decisionId,
        endpoint: '/v1/chat/completions',
        payload: outboundPayload,
        preferredProvider: providerAuthz.selectedProvider,
        allowFallback:
          parsedRequest.data.metadata?.allowProviderFallback !== false &&
          providerAuthz.allowedFallbackProviders.length > 0,
        authorizedProviders: providerAuthz.authorizedOrder,
        allowedFallbackProviders: providerAuthz.allowedFallbackProviders,
        providerPolicyVersion: providerAuthz.providerPolicyVersion,
        traceparent:
          typeof res.locals['traceparent'] === 'string' ? res.locals['traceparent'] : undefined,
        onProviderSelected: (meta) => {
          res.locals['vajraProvider'] = meta.providerId;
          providerAuditMeta = {
            requestedProvider: providerAuthz.requestedProvider,
            selectedProvider: providerAuthz.selectedProvider,
            actualProvider: meta.providerId,
            fallbackUsed: meta.fallbackUsed,
            attemptedProviders: [...meta.attemptedProviders],
            providerPolicyVersion: providerAuthz.providerPolicyVersion,
          };
          res.setHeader('x-vajra-provider', meta.providerId);
          res.setHeader('x-vajra-provider-fallback', String(meta.fallbackUsed));
          res.setHeader('x-vajra-provider-policy-version', providerAuthz.providerPolicyVersion);
        },
      });
      if (providerAuditMeta.actualProvider === null) {
        providerAuditMeta = {
          ...providerAuditMeta,
          actualProvider: provider.providerId,
          attemptedProviders: [provider.providerId],
        };
      }

      const validatedResponse = chatCompletionResponseSchema.safeParse(rawProviderResponse);
      if (!validatedResponse.success) {
        logger.error(
          { requestId, decisionId: decision.decisionId, providerId: provider.providerId },
          'provider_invalid_response',
        );
        await safeFinalize(
          'failed',
          503,
          'provider.invalid_response',
          'error',
          decision.policyVersion,
        );
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'invalid_provider_response',
            type: 'service_unavailable',
            message: 'Downstream provider returned an invalid response payload.',
            requestId,
            decisionId: decision.decisionId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }

      // Deterministic outbound response inspection (Output DLP).
      let outputRedactedCount = 0;
      const sanitizedChoices = [];
      for (const choice of validatedResponse.data.choices) {
        let outInspection: ReturnType<typeof inspectText>;
        try {
          outInspection =
            inspectionPool !== undefined
              ? await inspectionPool.inspectText(choice.message.content)
              : inspectText(choice.message.content, { maxInspectionChars });
        } catch (err) {
          logger.error(
            {
              requestId,
              decisionId: decision.decisionId,
              errorName: err instanceof Error ? err.name : 'UnknownError',
            },
            'output_inspection_failed_closed',
          );
          await safeFinalize(
            'failed',
            503,
            'output.inspection_unavailable',
            'error',
            decision.policyVersion,
          );
          res.status(503).json({
            error: {
              code: 'inspection_unavailable',
              type: 'service_unavailable',
              message: 'Output inspection failed; response was blocked fail-closed.',
              requestId,
              decisionId: decision.decisionId,
            },
          } satisfies ApiErrorResponse);
          return;
        }
        const outDecision = evaluateOutputPolicy(outInspection);
        if (outDecision.action === 'block') {
          logger.info(
            {
              requestId,
              ...(auth !== undefined ? { tenantId: auth.tenantId } : {}),
              decisionId: decision.decisionId,
              ruleIds: outDecision.ruleIds,
            },
            'output_dlp_blocked',
          );
          await safeFinalize(
            'failed',
            503,
            'output.policy_blocked',
            'blocked',
            decision.policyVersion,
          );
          res.status(503).json({
            error: {
              code: 'output_policy_violation',
              type: 'policy_violation',
              message: 'Provider output contained restricted sensitive data and was blocked.',
              requestId,
              decisionId: decision.decisionId,
              ruleIds: [...outDecision.ruleIds],
            },
          } satisfies ApiErrorResponse);
          return;
        }
        if (outDecision.action === 'mask') {
          const masked = redactText(choice.message.content, outDecision.findings, 'mask');
          outputRedactedCount += masked.records.length;
          sanitizedChoices.push({
            ...choice,
            message: { ...choice.message, content: masked.redactedText },
          });
        } else {
          sanitizedChoices.push(choice);
        }
      }

      if (outputRedactedCount > 0) {
        res.setHeader('x-vajra-output-redacted', 'true');
        logger.info(
          {
            requestId,
            ...(auth !== undefined ? { tenantId: auth.tenantId } : {}),
            decisionId: decision.decisionId,
            outputRedactedCount,
          },
          'output_dlp_redacted',
        );
      }

      res.locals['vajraTokensUsed'] = validatedResponse.data.usage.total_tokens;
      const finalized = await safeFinalize(
        'completed',
        200,
        'request.completed',
        outputRedactedCount > 0 ? 'ok_output_redacted' : 'ok',
        decision.policyVersion,
        { providerExecution: providerAuditMeta },
      );
      const ledgerOk = await safeAppendLedger(
        'request.completed',
        outputRedactedCount > 0 ? 'ok_output_redacted' : 'ok',
        decision.policyVersion,
        {
          decisionId: decision.decisionId,
          httpStatus: 200,
          outputRedactedCount,
          providerExecution: providerAuditMeta,
        },
      );
      if (!finalized || !ledgerOk) {
        const errorBody: ApiErrorResponse = {
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Audit finalization failed.',
            requestId,
            decisionId: decision.decisionId,
          },
        };
        res.status(503).json(errorBody);
        return;
      }

      res.status(200).json({ ...validatedResponse.data, choices: sanitizedChoices });
    } catch (err) {
      if (err instanceof ProviderAuthorizationError) {
        logger.info(
          {
            requestId,
            decisionId: decision.decisionId,
            code: err.code,
            providerPolicyVersion: err.providerPolicyVersion,
          },
          'provider_authorization_denied',
        );
        await safeFinalize(
          'failed',
          err.httpStatus,
          'provider.authorization_denied',
          'blocked',
          decision.policyVersion,
          { providerExecution: providerAuditMeta },
        );
        res.status(err.httpStatus).json({
          error: {
            code: err.code,
            type: err.httpStatus === 403 ? 'authorization_error' : 'service_unavailable',
            message: err.message,
            requestId,
            decisionId: decision.decisionId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      logger.error(
        {
          requestId,
          decisionId: decision.decisionId,
          providerId: provider.providerId,
          providerPolicyVersion: providerAuditMeta.providerPolicyVersion,
          errorName: err instanceof Error ? err.name : 'UnknownError',
        },
        'provider_call_failed',
      );
      res.locals['vajraProviderFailed'] = true;
      await safeFinalize('failed', 503, 'provider.call_failed', 'error', decision.policyVersion, {
        providerExecution: providerAuditMeta,
      });
      await safeAppendLedger('provider.call_failed', 'error', decision.policyVersion, {
        decisionId: decision.decisionId,
        httpStatus: 503,
        providerExecution: providerAuditMeta,
      });
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'provider_unavailable',
          type: 'service_unavailable',
          message: 'Downstream LLM provider is unavailable.',
          requestId,
          decisionId: decision.decisionId,
        },
      };
      res.status(503).json(errorBody);
    }
  });

  app.get(
    '/v1/approvals/:requestId/preview',
    createScopeGuard(['approvals:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (approvals === undefined) {
        res.status(503).json({
          error: {
            code: 'approval_service_unavailable',
            type: 'service_unavailable',
            message: 'Approval repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedId = uuidParamSchema.safeParse(req.params['requestId']);
      if (!parsedId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request_id',
            type: 'invalid_request_error',
            message: 'Request ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const data = await approvals.repository.getPendingApprovalPreview(
        auth.tenantId,
        parsedId.data,
      );
      if (data === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Approval request not found.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const preview: ApprovalPreviewResponse = {
        requestId: data.requestId,
        decisionId: data.decisionId,
        status: data.status,
        model: data.model,
        purpose: data.purpose,
        dataPrincipalRef: data.dataPrincipalRef,
        baseDecision: data.baseDecision,
        finalDecision: data.finalDecision,
        policyVersion: data.policyVersion,
        reasonCode: data.reasonCode,
        ruleIds: [...data.ruleIds],
        createdAt: data.createdAt.toISOString(),
      };
      res.status(200).json(preview);
    },
  );

  app.post(
    '/v1/approvals/:requestId/decide',
    createScopeGuard(['approvals:decide'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (approvals === undefined) {
        res.status(503).json({
          error: {
            code: 'approval_service_unavailable',
            type: 'service_unavailable',
            message: 'Approval service is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedId = uuidParamSchema.safeParse(req.params['requestId']);
      if (!parsedId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request_id',
            type: 'invalid_request_error',
            message: 'Request ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedBody = approvalDecisionRequestSchema.safeParse(req.body);
      if (!parsedBody.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request',
            type: 'invalid_request_error',
            message: 'Approval decision payload failed schema validation.',
            requestId,
            issues: formatSafeZodIssues(parsedBody.error),
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const preview = await approvals.repository.getPendingApprovalPreview(
        auth.tenantId,
        parsedId.data,
      );
      if (preview === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Approval request not found.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (
        preview.status !== 'pending_approval' ||
        preview.finalDecision !== 'REQUIRE_HUMAN_APPROVAL'
      ) {
        res.status(409).json({
          error: {
            code: 'decision_not_approvable',
            type: 'conflict_error',
            message: 'Only pending REQUIRE_HUMAN_APPROVAL decisions can be decided.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      if (parsedBody.data.decision === 'reject') {
        const rejected = await approvals.repository.recordApprovalRejection({
          tenantId: auth.tenantId,
          requestId: preview.requestId,
          decisionId: preview.decisionId,
          correlationId: requestId,
          approverId: auth.apiKeyId,
          approverActorType: 'api_key',
          policyVersion: preview.policyVersion,
        });
        if (!rejected) {
          res.status(409).json({
            error: {
              code: 'decision_not_approvable',
              type: 'conflict_error',
              message: 'Approval request is no longer pending.',
              requestId,
            },
          } satisfies ApiErrorResponse);
          return;
        }
        res.status(200).json({
          status: 'rejected',
          requestId: preview.requestId,
          decisionId: preview.decisionId,
        } satisfies ApprovalDecisionResponse);
        return;
      }

      if (approvals.signer === undefined || preview.requestHash === null) {
        res.status(503).json({
          error: {
            code: 'approval_service_unavailable',
            type: 'service_unavailable',
            message: 'Approval token signer or request digest is unavailable.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const now = new Date();
      const expiresAt = new Date(now.getTime() + parsedBody.data.ttlSeconds * 1000);
      const approvalId = crypto.randomUUID();
      const nonce = generateApprovalNonce();
      const nonceHash = hashApprovalNonce(nonce);

      await approvals.repository.createApprovalGrant({
        id: approvalId,
        tenantId: auth.tenantId,
        applicationId: preview.applicationId,
        requestId: preview.requestId,
        decisionId: preview.decisionId,
        correlationId: requestId,
        payloadDigest: preview.requestHash,
        digestVersion: APPROVAL_DIGEST_VERSION,
        policyVersion: preview.policyVersion,
        decisionVersion: 1,
        approvedRuleIds: [...preview.ruleIds],
        approverId: auth.apiKeyId,
        approverActorType: 'api_key',
        nonceHash,
        expiresAt,
      });

      const approvalToken = approvals.signer.sign({
        approvalId,
        tenantId: auth.tenantId,
        applicationId: preview.applicationId,
        requestId: preview.requestId,
        decisionId: preview.decisionId,
        payloadDigest: preview.requestHash,
        digestVersion: APPROVAL_DIGEST_VERSION,
        policyVersion: preview.policyVersion,
        decisionVersion: 1,
        approvedRuleIds: [...preview.ruleIds],
        approverId: auth.apiKeyId,
        issuedAt: now.toISOString(),
        expiresAt: expiresAt.toISOString(),
        nonce,
      });

      res.status(200).json({
        status: 'approved',
        approvalId,
        requestId: preview.requestId,
        decisionId: preview.decisionId,
        expiresAt: expiresAt.toISOString(),
        approvalToken,
      } satisfies ApprovalDecisionResponse);
    },
  );

  app.get(
    '/v1/requests/:id',
    createScopeGuard(['requests:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      if (repository === undefined) {
        res.status(503).json({
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Persistence repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const parsedId = uuidParamSchema.safeParse(req.params['id']);
      if (!parsedId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request_id',
            type: 'invalid_request_error',
            message: 'Request ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const record = await repository.getRequestById(auth.tenantId, parsedId.data);
      if (record === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Processing request not found.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      res.status(200).json(record);
    },
  );

  app.get(
    '/v1/decisions/:id',
    createScopeGuard(['decisions:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      if (repository === undefined) {
        res.status(503).json({
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Persistence repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const parsedId = uuidParamSchema.safeParse(req.params['id']);
      if (!parsedId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_decision_id',
            type: 'invalid_request_error',
            message: 'Decision ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const record = await repository.getDecisionById(auth.tenantId, parsedId.data);
      if (record === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Security decision not found.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      res.status(200).json(record);
    },
  );

  app.get(
    '/v1/audit-events',
    createScopeGuard(['audit:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      if (repository === undefined) {
        res.status(503).json({
          error: {
            code: 'persistence_unavailable',
            type: 'service_unavailable',
            message: 'Persistence repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const parsedQuery = auditEventsQuerySchema.safeParse(req.query);
      if (!parsedQuery.success) {
        res.status(400).json({
          error: {
            code: 'invalid_query',
            type: 'invalid_request_error',
            message: 'Query parameters failed schema validation.',
            requestId,
            issues: formatSafeZodIssues(parsedQuery.error),
          },
        } satisfies ApiErrorResponse);
        return;
      }

      try {
        const page = await repository.listAuditEvents({
          tenantId: auth.tenantId,
          limit: parsedQuery.data.limit,
          cursor: parsedQuery.data.cursor,
        });
        res.status(200).json(page);
      } catch (err) {
        if (err instanceof InvalidAuditCursorError) {
          res.status(400).json({
            error: {
              code: 'invalid_cursor',
              type: 'invalid_request_error',
              message: 'Pagination cursor is invalid.',
              requestId,
            },
          } satisfies ApiErrorResponse);
          return;
        }
        throw err;
      }
    },
  );

  app.get(
    '/v1/ledger/events',
    createScopeGuard(['audit:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (ledger === undefined) {
        res.status(503).json({
          error: {
            code: 'ledger_unavailable',
            type: 'service_unavailable',
            message: 'Ledger repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedQuery = ledgerEventsQuerySchema.safeParse(req.query);
      if (!parsedQuery.success) {
        res.status(400).json({
          error: {
            code: 'invalid_query',
            type: 'invalid_request_error',
            message: 'Ledger query parameters failed schema validation.',
            requestId,
            issues: formatSafeZodIssues(parsedQuery.error),
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const page = await ledger.repository.listEvents({
        tenantId: auth.tenantId,
        limit: parsedQuery.data.limit,
        afterSeq: parsedQuery.data.afterSeq,
      });
      res.status(200).json(page);
    },
  );

  app.get(
    '/v1/ledger/verify',
    createScopeGuard(['audit:read'], getRequestId),
    async (_req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (ledger === undefined) {
        res.status(503).json({
          error: {
            code: 'ledger_unavailable',
            type: 'service_unavailable',
            message: 'Ledger repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const [events, anchors] = await Promise.all([
        ledger.repository.listAllEvents(auth.tenantId),
        ledger.repository.listAnchors(auth.tenantId),
      ]);
      const result = await verifyLedgerIntegrity({
        events,
        anchors,
        rootVerifier: ledger.rootVerifier,
        anchorSink: ledger.anchorSink,
      });
      res.setHeader('x-vajra-ledger-intact', String(result.intact));
      res.status(200).json(result);
    },
  );

  app.post(
    '/v1/deletion-requests',
    createScopeGuard(['deletions:write'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (deletions === undefined || principalRefSecret === undefined) {
        res.status(503).json({
          error: {
            code: 'deletion_service_unavailable',
            type: 'service_unavailable',
            message:
              'Deletion repository or PRINCIPAL_REF_SECRET is not configured; request failed closed.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedBody = createDeletionRequestSchema.safeParse(req.body);
      if (!parsedBody.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request',
            type: 'invalid_request_error',
            message: 'Deletion request payload failed schema validation.',
            requestId,
            issues: formatSafeZodIssues(parsedBody.error),
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const dataPrincipalRef = deriveDataPrincipalRef(
        auth.tenantId,
        parsedBody.data.dataPrincipalRef,
        principalRefSecret,
      );
      const idempotencyKey =
        parsedBody.data.idempotencyKey ??
        req.header('idempotency-key') ??
        `del_${crypto.randomUUID()}`;
      const parsedKey = idempotencyKeySchema.safeParse(idempotencyKey);
      if (!parsedKey.success) {
        res.status(400).json({
          error: {
            code: 'invalid_idempotency_key',
            type: 'invalid_request_error',
            message: 'Idempotency key failed format validation.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const created = await deletions.createDeletionJobWithOutbox({
        tenantId: auth.tenantId,
        applicationId: auth.applicationId,
        requestedByApiKeyId: auth.apiKeyId,
        correlationId: requestId,
        traceId: typeof res.locals['traceId'] === 'string' ? res.locals['traceId'] : null,
        idempotencyKey: parsedKey.data,
        dataPrincipalRef,
        reasonCode: parsedBody.data.reasonCode,
      });
      if (!created.created && !created.matched) {
        res.status(409).json({
          error: {
            code: 'idempotency_conflict',
            type: 'conflict_error',
            message:
              'A deletion request with this idempotency key already exists for a different principal.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }

      const disclosure =
        'External LLM provider-side deletion is NOT claimed or verified unless explicitly supported by the vendor API.';
      if (created.created && ledger !== undefined) {
        await ledger.repository.appendEvent({
          tenantId: auth.tenantId,
          requestId: null,
          correlationId: requestId,
          traceId: typeof res.locals['traceId'] === 'string' ? res.locals['traceId'] : null,
          eventType: 'deletion.requested',
          outcome: 'queued',
          actorType: 'api_key',
          actorId: auth.apiKeyId,
          metadata: {
            deletionJobId: created.job.id,
            dataPrincipalRef,
            providerDeletionClaimed: false,
          },
        });
      }
      const responseBody: DeletionRequestAcceptedResponse = {
        idempotentReplay: !created.created,
        job: created.job,
        disclosure,
      };
      res.status(created.created ? 202 : 200).json(responseBody);
    },
  );

  app.get(
    '/v1/deletion-requests/:id',
    createScopeGuard(['deletions:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (deletions === undefined) {
        res.status(503).json({
          error: {
            code: 'deletion_service_unavailable',
            type: 'service_unavailable',
            message: 'Deletion repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedId = uuidParamSchema.safeParse(req.params['id']);
      if (!parsedId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request_id',
            type: 'invalid_request_error',
            message: 'Deletion job ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const job = await deletions.getDeletionJobById(auth.tenantId, parsedId.data);
      if (job === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Deletion job not found.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      res.status(200).json(job);
    },
  );

  app.post(
    '/v1/deletion-requests/:id/retry',
    createScopeGuard(['deletions:write'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (deletions === undefined) {
        res.status(503).json({
          error: {
            code: 'deletion_service_unavailable',
            type: 'service_unavailable',
            message: 'Deletion repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedId = uuidParamSchema.safeParse(req.params['id']);
      if (!parsedId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request_id',
            type: 'invalid_request_error',
            message: 'Deletion job ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const job = await deletions.requestRetry(auth.tenantId, parsedId.data);
      if (job === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Deletion job not found.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      res.status(200).json(job);
    },
  );

  app.get(
    '/v1/admin/provider-policies/:applicationId',
    createScopeGuard(['admin:policies:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const reader = governance?.readRepository ?? providerPolicies;
      if (reader === undefined) {
        res.status(503).json({
          error: {
            code: 'provider_policy_unavailable',
            type: 'service_unavailable',
            message: 'Provider policy repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedAppId = uuidParamSchema.safeParse(req.params['applicationId']);
      if (!parsedAppId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_application_id',
            type: 'invalid_request_error',
            message: 'Application ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const policy = await reader.getProviderPolicy(auth.tenantId, parsedAppId.data);
      if (policy === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Provider policy not found for this application.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      res.status(200).json(policy);
    },
  );

  app.put(
    '/v1/admin/provider-policies/:applicationId',
    createScopeGuard(['admin:policies:write'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (governance?.adminRepository === undefined) {
        res.status(503).json({
          error: {
            code: 'governance_admin_unavailable',
            type: 'service_unavailable',
            message:
              'Privileged governance admin repository is not configured; policy write failed closed.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedAppId = uuidParamSchema.safeParse(req.params['applicationId']);
      if (!parsedAppId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_application_id',
            type: 'invalid_request_error',
            message: 'Application ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedBody = upsertProviderPolicyRequestSchema.safeParse(req.body);
      if (!parsedBody.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request',
            type: 'invalid_request_error',
            message: 'Provider policy payload failed schema validation.',
            requestId,
            issues: formatSafeZodIssues(parsedBody.error),
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const updated = await governance.adminRepository.upsertProviderPolicy({
        tenantId: auth.tenantId,
        applicationId: parsedAppId.data,
        allowedProviders: parsedBody.data.allowedProviders,
        allowedFallbackProviders: parsedBody.data.allowedFallbackProviders,
        policyVersion: parsedBody.data.policyVersion,
        enabled: parsedBody.data.enabled,
      });
      if (updated === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Application not found in authenticated tenant scope.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (ledger !== undefined) {
        await ledger.repository.appendEvent({
          tenantId: auth.tenantId,
          requestId: null,
          correlationId: requestId,
          traceId: typeof res.locals['traceId'] === 'string' ? res.locals['traceId'] : null,
          eventType: 'governance.provider_policy_updated',
          outcome: updated.enabled ? 'enabled' : 'disabled',
          actorType: 'api_key',
          actorId: auth.apiKeyId,
          policyVersion: updated.policyVersion,
          metadata: {
            applicationId: updated.applicationId,
            allowedProviderCount: updated.allowedProviders.length,
            allowedFallbackCount: updated.allowedFallbackProviders.length,
            enabled: updated.enabled,
          },
        });
      }
      res.status(200).json(updated);
    },
  );

  app.get(
    '/v1/admin/applications/:applicationId/purposes',
    createScopeGuard(['admin:policies:read'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (governance?.readRepository === undefined) {
        res.status(503).json({
          error: {
            code: 'governance_read_unavailable',
            type: 'service_unavailable',
            message: 'Governance read repository is not configured.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedAppId = uuidParamSchema.safeParse(req.params['applicationId']);
      if (!parsedAppId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_application_id',
            type: 'invalid_request_error',
            message: 'Application ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const record = await governance.readRepository.getApplicationPurposes(
        auth.tenantId,
        parsedAppId.data,
      );
      if (record === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Application not found in authenticated tenant scope.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      res.status(200).json(record);
    },
  );

  app.put(
    '/v1/admin/applications/:applicationId/purposes',
    createScopeGuard(['admin:policies:write'], getRequestId),
    async (req: Request, res: Response) => {
      const requestId = getRequestId(res);
      const auth = getAuthContext(res);
      if (auth === undefined) {
        res.status(401).json({
          error: {
            code: 'invalid_api_key',
            type: 'authentication_error',
            message: 'Valid API key credentials are required.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      if (governance?.adminRepository === undefined) {
        res.status(503).json({
          error: {
            code: 'governance_admin_unavailable',
            type: 'service_unavailable',
            message:
              'Privileged governance admin repository is not configured; purpose update failed closed.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedAppId = uuidParamSchema.safeParse(req.params['applicationId']);
      if (!parsedAppId.success) {
        res.status(400).json({
          error: {
            code: 'invalid_application_id',
            type: 'invalid_request_error',
            message: 'Application ID must be a valid UUID.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const parsedBody = updateApplicationPurposesRequestSchema.safeParse(req.body);
      if (!parsedBody.success) {
        res.status(400).json({
          error: {
            code: 'invalid_request',
            type: 'invalid_request_error',
            message: 'Application purposes payload failed schema validation.',
            requestId,
            issues: formatSafeZodIssues(parsedBody.error),
          },
        } satisfies ApiErrorResponse);
        return;
      }
      const updated = await governance.adminRepository.updateApplicationPurposes({
        tenantId: auth.tenantId,
        applicationId: parsedAppId.data,
        allowedPurposes: parsedBody.data.allowedPurposes,
      });
      if (updated === null) {
        res.status(404).json({
          error: {
            code: 'not_found',
            type: 'not_found',
            message: 'Application not found in authenticated tenant scope.',
            requestId,
          },
        } satisfies ApiErrorResponse);
        return;
      }
      // Clear verified API-key cache immediately so removed purposes are rejected right away.
      options.auth?.cache?.clear();
      if (ledger !== undefined) {
        await ledger.repository.appendEvent({
          tenantId: auth.tenantId,
          requestId: null,
          correlationId: requestId,
          traceId: typeof res.locals['traceId'] === 'string' ? res.locals['traceId'] : null,
          eventType: 'governance.application_purposes_updated',
          outcome: 'updated',
          actorType: 'api_key',
          actorId: auth.apiKeyId,
          metadata: {
            applicationId: updated.applicationId,
            allowedPurposeCount: updated.allowedPurposes.length,
          },
        });
      }
      res.status(200).json(updated);
    },
  );

  app.get('/v1/metrics', createScopeGuard(['audit:read'], getRequestId), (_req, res) => {
    res.setHeader('content-type', 'text/plain; version=0.0.4; charset=utf-8');
    res.status(200).send(telemetry.formatPrometheusMetrics());
  });

  app.use((_req: Request, res: Response) => {
    const errorBody: ApiErrorResponse = {
      error: {
        code: 'not_found',
        type: 'not_found',
        message: 'Route not found.',
        requestId: getRequestId(res),
      },
    };
    res.status(404).json(errorBody);
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const requestId = getRequestId(res);
    if (isPayloadTooLargeError(err)) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'payload_too_large',
          type: 'invalid_request_error',
          message: 'Request body exceeds maximum allowed size.',
          requestId,
        },
      };
      res.status(413).json(errorBody);
      return;
    }

    if (isMalformedJsonError(err)) {
      const errorBody: ApiErrorResponse = {
        error: {
          code: 'malformed_json',
          type: 'invalid_request_error',
          message: 'Request body is not valid JSON.',
          requestId,
        },
      };
      res.status(400).json(errorBody);
      return;
    }

    errorReporter?.captureException(err, {
      requestId,
      traceId: typeof res.locals['traceId'] === 'string' ? res.locals['traceId'] : null,
    });
    logger.error(
      {
        requestId,
        errorName: err instanceof Error ? err.name : 'UnknownError',
      },
      'unhandled_api_error',
    );
    const errorBody: ApiErrorResponse = {
      error: {
        code: 'internal_error',
        type: 'internal_error',
        message: 'An unexpected internal error occurred.',
        requestId,
      },
    };
    res.status(500).json(errorBody);
  });

  return app;
}
