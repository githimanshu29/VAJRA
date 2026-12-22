import { z } from 'zod';
import type { ChatCompletionResponse, ProviderChatCompletionPayload } from './chat.js';

export const LLM_PROVIDER_IDS = ['groq', 'gemini'] as const;
export const llmProviderIdSchema = z.enum(LLM_PROVIDER_IDS);
export type LlmProviderId = z.infer<typeof llmProviderIdSchema>;

/**
 * Valid provider identifier slug accepted at policy and routing boundaries.
 * Allows unauthorized vendor names like "openai" to pass syntactic validation
 * and be deterministically denied with HTTP 403 `provider_not_allowed`.
 */
export const providerSlugSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z][a-z0-9_-]{0,63}$/, {
    error: 'Provider identifier must be a lowercase alphanumeric slug.',
  });
export type ProviderSlug = z.infer<typeof providerSlugSchema>;

export const PREFERRED_PROVIDERS = ['auto', 'groq', 'gemini'] as const;
export const preferredProviderSchema = z.union([z.literal('auto'), providerSlugSchema]);
export type PreferredProvider = z.infer<typeof preferredProviderSchema>;

export const providerStatusItemSchema = z.strictObject({
  id: providerSlugSchema,
  configured: z.boolean(),
  model: z.string().min(1).nullable(),
  status: z.enum(['available', 'cooldown', 'unconfigured']),
  cooldownUntil: z.iso.datetime().nullable(),
});
export type ProviderStatusItem = z.infer<typeof providerStatusItemSchema>;

export const providersListResponseSchema = z.strictObject({
  defaultProvider: preferredProviderSchema,
  policyVersion: z.string().min(1).optional(),
  providers: z.array(providerStatusItemSchema),
});
export type ProvidersListResponse = z.infer<typeof providersListResponseSchema>;

/**
 * Authoritative tenant/application-scoped provider authorization policy.
 * Empty `allowedProviders` is strictly default-deny (never "allow all").
 */
export const providerPolicySchema = z.strictObject({
  tenantId: z.uuid(),
  applicationId: z.uuid(),
  allowedProviders: z.array(providerSlugSchema),
  allowedFallbackProviders: z.array(providerSlugSchema),
  policyVersion: z.string().min(1).max(64),
  enabled: z.boolean(),
  createdAt: z.iso.datetime().optional(),
  updatedAt: z.iso.datetime().optional(),
});
export type ProviderPolicy = z.infer<typeof providerPolicySchema>;

/**
 * Admin request body for creating or replacing an application's provider policy.
 * `tenantId` and `applicationId` are strictly derived from auth context and URL params.
 */
export const upsertProviderPolicyRequestSchema = z.strictObject({
  allowedProviders: z.array(providerSlugSchema).max(32),
  allowedFallbackProviders: z.array(providerSlugSchema).max(32),
  policyVersion: z.string().trim().min(1).max(64),
  enabled: z.boolean(),
});
export type UpsertProviderPolicyRequest = z.infer<typeof upsertProviderPolicyRequestSchema>;

export const purposeSlugSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[a-z0-9][a-z0-9_.:-]{0,127}$/, {
    error: 'Purpose identifier must be a lowercase slug using [a-z0-9_.:-].',
  });
export type PurposeSlug = z.infer<typeof purposeSlugSchema>;

export const updateApplicationPurposesRequestSchema = z.strictObject({
  allowedPurposes: z.array(purposeSlugSchema).max(64),
});
export type UpdateApplicationPurposesRequest = z.infer<
  typeof updateApplicationPurposesRequestSchema
>;

export const applicationPurposesResponseSchema = z.strictObject({
  tenantId: z.uuid(),
  applicationId: z.uuid(),
  allowedPurposes: z.array(purposeSlugSchema).max(64),
  updatedAt: z.iso.datetime(),
});
export type ApplicationPurposesResponse = z.infer<typeof applicationPurposesResponseSchema>;

export type ProviderAuthorizationDenyCode =
  | 'provider_policy_missing'
  | 'provider_policy_disabled'
  | 'provider_not_allowed'
  | 'provider_unavailable';

export class ProviderAuthorizationError extends Error {
  public readonly code: ProviderAuthorizationDenyCode;
  public readonly httpStatus: 403 | 503;
  public readonly providerPolicyVersion: string | null;

  constructor(
    code: ProviderAuthorizationDenyCode,
    message: string,
    httpStatus: 403 | 503 = 403,
    providerPolicyVersion: string | null = null,
  ) {
    super(message);
    this.name = 'ProviderAuthorizationError';
    this.code = code;
    this.httpStatus = httpStatus;
    this.providerPolicyVersion = providerPolicyVersion;
  }
}

export interface ResolveProviderOrderInput {
  readonly policy: ProviderPolicy | null;
  readonly requestedProvider?: string | undefined;
  readonly allowCallerFallback?: boolean | undefined;
  readonly configuredProviders?: readonly string[] | undefined;
  readonly defaultProvider?: string | undefined;
}

export type ResolveProviderOrderResult =
  | {
      readonly ok: true;
      readonly requestedProvider: string;
      readonly selectedProvider: string;
      readonly authorizedOrder: readonly string[];
      readonly allowedFallbackProviders: readonly string[];
      readonly providerPolicyVersion: string;
    }
  | {
      readonly ok: false;
      readonly code: ProviderAuthorizationDenyCode;
      readonly httpStatus: 403 | 503;
      readonly message: string;
      readonly requestedProvider: string;
      readonly providerPolicyVersion: string | null;
    };

/**
 * Pure fail-closed provider authorization resolver shared across Sentinel, Cortex,
 * Lexicon, and ShieldBench. Caller fields (`preferredProvider`, `allowProviderFallback`)
 * can only narrow within the tenant/application allowlist, never expand it.
 */
export function resolveAuthorizedProviderOrder(
  input: ResolveProviderOrderInput,
): ResolveProviderOrderResult {
  const requested =
    input.requestedProvider !== undefined && input.requestedProvider.length > 0
      ? input.requestedProvider
      : input.defaultProvider !== undefined && input.defaultProvider.length > 0
        ? input.defaultProvider
        : 'auto';

  if (input.policy === null) {
    return {
      ok: false,
      code: 'provider_policy_missing',
      httpStatus: 403,
      message: 'No provider policy is registered for this tenant and application.',
      requestedProvider: requested,
      providerPolicyVersion: null,
    };
  }

  const parsedPolicy = providerPolicySchema.safeParse(input.policy);
  if (!parsedPolicy.success) {
    return {
      ok: false,
      code: 'provider_policy_missing',
      httpStatus: 403,
      message: 'Provider policy failed validation; request denied fail-closed.',
      requestedProvider: requested,
      providerPolicyVersion: null,
    };
  }

  const policy = parsedPolicy.data;
  if (!policy.enabled) {
    return {
      ok: false,
      code: 'provider_policy_disabled',
      httpStatus: 403,
      message: 'Provider policy is disabled for this tenant and application.',
      requestedProvider: requested,
      providerPolicyVersion: policy.policyVersion,
    };
  }

  const allowedSet = new Set(policy.allowedProviders);
  if (allowedSet.size === 0) {
    return {
      ok: false,
      code: 'provider_not_allowed',
      httpStatus: 403,
      message: 'Provider policy allows zero providers (default deny).',
      requestedProvider: requested,
      providerPolicyVersion: policy.policyVersion,
    };
  }

  const configuredList = input.configuredProviders;
  const configuredSet = configuredList !== undefined ? new Set(configuredList) : undefined;

  let primary: string | undefined;
  if (requested !== 'auto') {
    if (!allowedSet.has(requested)) {
      return {
        ok: false,
        code: 'provider_not_allowed',
        httpStatus: 403,
        message: 'Requested provider is not permitted by the application provider policy.',
        requestedProvider: requested,
        providerPolicyVersion: policy.policyVersion,
      };
    }
    if (configuredSet !== undefined && !configuredSet.has(requested)) {
      return {
        ok: false,
        code: 'provider_unavailable',
        httpStatus: 503,
        message: 'Authorized provider is not currently configured on this gateway.',
        requestedProvider: requested,
        providerPolicyVersion: policy.policyVersion,
      };
    }
    primary = requested;
  } else {
    primary =
      configuredSet !== undefined
        ? policy.allowedProviders.find((id) => configuredSet.has(id))
        : policy.allowedProviders[0];
    if (primary === undefined) {
      return {
        ok: false,
        code: 'provider_unavailable',
        httpStatus: 503,
        message: 'No authorized provider is currently configured on this gateway.',
        requestedProvider: requested,
        providerPolicyVersion: policy.policyVersion,
      };
    }
  }

  const callerAllowsFallback = input.allowCallerFallback !== false;
  const fallbackCandidates: string[] = [];
  if (callerAllowsFallback) {
    const seen = new Set<string>([primary]);
    for (const candidate of policy.allowedFallbackProviders) {
      if (seen.has(candidate)) continue;
      if (configuredSet !== undefined && !configuredSet.has(candidate)) continue;
      seen.add(candidate);
      fallbackCandidates.push(candidate);
    }
  }

  return {
    ok: true,
    requestedProvider: requested,
    selectedProvider: primary,
    authorizedOrder: [primary, ...fallbackCandidates],
    allowedFallbackProviders: fallbackCandidates,
    providerPolicyVersion: policy.policyVersion,
  };
}

/**
 * Authorizes a single external or local provider ID against the tenant/application policy.
 * Used by Cortex adapters, Lexicon embedding providers, and reranking adapters.
 */
export function authorizeSingleProvider(
  policy: ProviderPolicy | null,
  providerId: string,
  role: 'primary' | 'fallback' = 'primary',
):
  | { readonly ok: true; readonly policyVersion: string }
  | { readonly ok: false; readonly error: ProviderAuthorizationError } {
  if (policy === null) {
    return {
      ok: false,
      error: new ProviderAuthorizationError(
        'provider_policy_missing',
        'No provider policy is registered for this tenant and application.',
        403,
        null,
      ),
    };
  }
  const parsed = providerPolicySchema.safeParse(policy);
  if (!parsed.success) {
    return {
      ok: false,
      error: new ProviderAuthorizationError(
        'provider_policy_missing',
        'Provider policy failed validation; access denied fail-closed.',
        403,
        null,
      ),
    };
  }
  if (!parsed.data.enabled) {
    return {
      ok: false,
      error: new ProviderAuthorizationError(
        'provider_policy_disabled',
        'Provider policy is disabled for this tenant and application.',
        403,
        parsed.data.policyVersion,
      ),
    };
  }
  const permitted =
    role === 'fallback'
      ? parsed.data.allowedFallbackProviders.includes(providerId)
      : parsed.data.allowedProviders.includes(providerId);
  if (!permitted) {
    return {
      ok: false,
      error: new ProviderAuthorizationError(
        'provider_not_allowed',
        `Provider '${providerId}' is not authorized by policy version '${parsed.data.policyVersion}'.`,
        403,
        parsed.data.policyVersion,
      ),
    };
  }
  return { ok: true, policyVersion: parsed.data.policyVersion };
}

export interface ProviderSelectionMeta {
  readonly providerId: string;
  readonly fallbackUsed: boolean;
  readonly attemptedProviders: readonly string[];
}

export const providerExecutionAuditMetaSchema = z.strictObject({
  requestedProvider: z.string().min(1).max(64),
  selectedProvider: z.string().min(1).max(64),
  actualProvider: z.string().min(1).max(64).nullable(),
  fallbackUsed: z.boolean(),
  attemptedProviders: z.array(z.string().min(1).max(64)),
  providerPolicyVersion: z.string().min(1).max(64).nullable(),
});
export type ProviderExecutionAuditMeta = z.infer<typeof providerExecutionAuditMetaSchema>;

export interface ProviderCompletionInput {
  readonly requestId: string;
  readonly decisionId: string;
  readonly endpoint: string;
  readonly payload: ProviderChatCompletionPayload;
  readonly preferredProvider?: PreferredProvider | undefined;
  readonly allowFallback?: boolean | undefined;
  readonly authorizedProviders?: readonly string[] | undefined;
  readonly allowedFallbackProviders?: readonly string[] | undefined;
  readonly providerPolicyVersion?: string | undefined;
  readonly traceparent?: string | undefined;
  readonly onProviderSelected?: ((meta: ProviderSelectionMeta) => void) | undefined;
}

export interface LlmProvider {
  readonly providerId: string;
  complete(input: ProviderCompletionInput): Promise<ChatCompletionResponse>;
  listProviders?(): ProvidersListResponse;
  configuredProviderIds?(): readonly string[];
}
