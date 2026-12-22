import type { Logger } from 'pino';
import {
  LLM_PROVIDER_IDS,
  ProviderAuthorizationError,
  type ChatCompletionResponse,
  type LlmProvider,
  type LlmProviderId,
  type PreferredProvider,
  type ProviderCompletionInput,
  type ProvidersListResponse,
  type ProviderStatusItem,
} from '@vajra/shared-types';
import { z } from 'zod';

const upstreamResponseSchema = z.object({
  id: z.string().min(1).optional(),
  object: z.string().optional(),
  created: z.number().int().min(0).optional(),
  model: z.string().min(1).optional(),
  choices: z
    .array(
      z.object({
        index: z.number().int().min(0).optional(),
        message: z.object({
          role: z.string().optional(),
          content: z.string().nullable().optional(),
        }),
        finish_reason: z.string().nullable().optional(),
      }),
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: z.number().int().min(0).optional(),
      completion_tokens: z.number().int().min(0).optional(),
      total_tokens: z.number().int().min(0).optional(),
    })
    .optional(),
});

export class ProviderHttpError extends Error {
  public readonly providerId: LlmProviderId;
  public readonly statusCode: number | null;
  public readonly retryable: boolean;

  constructor(
    providerId: LlmProviderId,
    statusCode: number | null,
    retryable: boolean,
    message: string,
  ) {
    super(message);
    this.name = 'ProviderHttpError';
    this.providerId = providerId;
    this.statusCode = statusCode;
    this.retryable = retryable;
  }
}

export interface OpenAiCompatibleProviderConfig {
  readonly providerId: LlmProviderId;
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly defaultModel: string;
  readonly timeoutMs?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}

export interface NamedLlmProvider extends LlmProvider {
  readonly providerId: LlmProviderId;
  readonly defaultModel: string;
}

function normalizeFinishReason(
  raw: string | null | undefined,
): ChatCompletionResponse['choices'][0]['finish_reason'] {
  if (raw === 'length') return 'length';
  if (raw === 'content_filter') return 'content_filter';
  return 'stop';
}

/**
 * OpenAI-compatible downstream LLM provider adapter (works with Groq/Qwen and Gemini).
 * Never logs or echoes API keys or prompt contents.
 */
export function createOpenAiCompatibleProvider(
  config: OpenAiCompatibleProviderConfig,
): NamedLlmProvider {
  const fetchFn = config.fetchImpl ?? fetch;
  const endpoint = `${config.baseUrl.replace(/\/+$/, '')}/chat/completions`;
  const timeoutMs = config.timeoutMs ?? 15_000;

  return {
    providerId: config.providerId,
    defaultModel: config.defaultModel,

    async complete(input: ProviderCompletionInput): Promise<ChatCompletionResponse> {
      const targetModel =
        input.preferredProvider === config.providerId &&
        input.payload.model !== 'auto' &&
        input.payload.model.length > 0
          ? input.payload.model
          : config.defaultModel;

      const body = JSON.stringify({
        model: targetModel,
        messages: input.payload.messages,
        ...(input.payload.temperature !== undefined
          ? { temperature: input.payload.temperature }
          : {}),
        ...(input.payload.max_tokens !== undefined ? { max_tokens: input.payload.max_tokens } : {}),
        stream: false,
      });

      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort();
      }, timeoutMs);

      let response: Response;
      try {
        response = await fetchFn(endpoint, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${config.apiKey}`,
            ...(input.traceparent !== undefined ? { traceparent: input.traceparent } : {}),
          },
          body,
          signal: controller.signal,
        });
      } catch {
        throw new ProviderHttpError(
          config.providerId,
          null,
          true,
          `Upstream provider ${config.providerId} request failed or timed out.`,
        );
      } finally {
        clearTimeout(timer);
      }

      if (!response.ok) {
        const retryable = response.status === 429 || response.status >= 500;
        throw new ProviderHttpError(
          config.providerId,
          response.status,
          retryable,
          `Upstream provider ${config.providerId} returned HTTP ${String(response.status)}.`,
        );
      }

      let rawJson: unknown;
      try {
        rawJson = await response.json();
      } catch {
        throw new ProviderHttpError(
          config.providerId,
          response.status,
          true,
          `Upstream provider ${config.providerId} returned invalid JSON.`,
        );
      }

      const parsed = upstreamResponseSchema.safeParse(rawJson);
      if (!parsed.success) {
        throw new ProviderHttpError(
          config.providerId,
          response.status,
          false,
          `Upstream provider ${config.providerId} response failed schema validation.`,
        );
      }

      const data = parsed.data;
      const promptTokens = data.usage?.prompt_tokens ?? 0;
      const completionTokens = data.usage?.completion_tokens ?? 0;
      const totalTokens = data.usage?.total_tokens ?? promptTokens + completionTokens;

      return {
        id: data.id ?? `${config.providerId}-${input.requestId}`,
        object: 'chat.completion',
        created: data.created ?? Math.floor(Date.now() / 1000),
        model: data.model ?? targetModel,
        choices: data.choices.map((choice, idx) => ({
          index: choice.index ?? idx,
          message: {
            role: 'assistant' as const,
            content: choice.message.content ?? '',
          },
          finish_reason: normalizeFinishReason(choice.finish_reason),
        })),
        usage: {
          prompt_tokens: promptTokens,
          completion_tokens: completionTokens,
          total_tokens: totalTokens,
        },
      };
    },
  };
}

export interface CreateFailoverLlmProviderOptions {
  readonly providers: readonly NamedLlmProvider[];
  readonly defaultProvider?: PreferredProvider | undefined;
  readonly cooldownMs?: number | undefined;
  readonly logger?: Logger | undefined;
}

/**
 * Multi-provider router with UI selection (`auto | groq | gemini`) and automatic
 * cooldown-based failover on quota/rate-limit (429), 5xx, or timeout errors.
 */
export function createFailoverLlmProvider(options: CreateFailoverLlmProviderOptions): LlmProvider {
  if (options.providers.length === 0) {
    throw new Error('createFailoverLlmProvider requires at least one configured provider.');
  }
  const byId = new Map<string, NamedLlmProvider>();
  for (const p of options.providers) {
    byId.set(p.providerId, p);
  }
  const configuredOrder: string[] = options.providers.map((p) => p.providerId);
  const firstId = configuredOrder[0];
  const defaultPref: PreferredProvider =
    options.defaultProvider !== undefined &&
    (options.defaultProvider === 'auto' || byId.has(options.defaultProvider))
      ? options.defaultProvider
      : 'auto';
  const cooldownMs = Math.max(0, options.cooldownMs ?? 60_000);
  const cooldownUntil = new Map<string, number>();

  const buildOrder = (
    preferred: PreferredProvider | undefined,
    allowFallback: boolean,
  ): string[] => {
    const requested = preferred ?? defaultPref;
    const primary: string | undefined =
      requested !== 'auto' && byId.has(requested)
        ? requested
        : defaultPref !== 'auto' && byId.has(defaultPref)
          ? defaultPref
          : firstId;

    if (primary === undefined) {
      return [];
    }
    if (!allowFallback) {
      return [primary];
    }

    const baseList = [primary, ...configuredOrder.filter((id) => id !== primary)];
    const now = Date.now();
    const ready = baseList.filter((id) => (cooldownUntil.get(id) ?? 0) <= now);
    const cooling = baseList.filter((id) => (cooldownUntil.get(id) ?? 0) > now);
    // Keep explicit UI choice first unless it is cooling down and another provider is ready.
    return ready.length > 0 ? [...ready, ...cooling] : cooling;
  };

  return {
    providerId: `failover(${configuredOrder.join('->')})`,

    configuredProviderIds(): readonly string[] {
      return [...configuredOrder];
    },

    async complete(input: ProviderCompletionInput): Promise<ChatCompletionResponse> {
      const hasExplicitAllowlist = input.authorizedProviders !== undefined;
      const authorizedSet = hasExplicitAllowlist ? new Set(input.authorizedProviders) : undefined;
      const fallbackSet = hasExplicitAllowlist
        ? new Set(input.allowedFallbackProviders ?? [])
        : undefined;
      const allowFallback = hasExplicitAllowlist
        ? input.allowFallback !== false && (fallbackSet?.size ?? 0) > 0
        : input.allowFallback !== false;
      const requested = input.preferredProvider ?? defaultPref;

      if (input.authorizedProviders !== undefined) {
        if (input.authorizedProviders.length === 0) {
          throw new ProviderAuthorizationError(
            'provider_not_allowed',
            'Provider policy allows zero providers (default deny).',
            403,
            input.providerPolicyVersion ?? null,
          );
        }
        if (requested !== 'auto' && authorizedSet !== undefined && !authorizedSet.has(requested)) {
          throw new ProviderAuthorizationError(
            'provider_not_allowed',
            'Requested provider is not permitted by the application provider policy.',
            403,
            input.providerPolicyVersion ?? null,
          );
        }
      } else if (requested !== 'auto' && !byId.has(requested)) {
        throw new ProviderHttpError(
          requested as LlmProviderId,
          null,
          false,
          `Requested provider ${requested} is not configured.`,
        );
      }

      const rawOrder = hasExplicitAllowlist
        ? (input.authorizedProviders ?? []).filter((id) => byId.has(id))
        : buildOrder(requested, allowFallback);

      const now = Date.now();
      const order = (() => {
        if (!hasExplicitAllowlist) {
          return rawOrder;
        }
        const primary = rawOrder[0];
        if (primary === undefined) {
          return [];
        }
        if (!allowFallback) {
          return [primary];
        }
        const candidates = [
          primary,
          ...rawOrder.slice(1).filter((id) => fallbackSet?.has(id) === true),
        ];
        // Honor explicit primary first if not cooling; skip cooling provider only to an approved fallback.
        const ready = candidates.filter((id) => (cooldownUntil.get(id) ?? 0) <= now);
        const cooling = candidates.filter((id) => (cooldownUntil.get(id) ?? 0) > now);
        return ready.length > 0 ? [...ready, ...cooling] : cooling;
      })();

      if (order.length === 0) {
        throw new ProviderHttpError(
          (requested !== 'auto' ? requested : (firstId ?? 'groq')) as LlmProviderId,
          null,
          false,
          'No authorized downstream LLM provider is configured.',
        );
      }

      const attempted: string[] = [];
      let lastError: unknown;

      for (let i = 0; i < order.length; i += 1) {
        const providerId = order[i];
        const provider = providerId !== undefined ? byId.get(providerId) : undefined;
        if (providerId === undefined || provider === undefined) {
          continue;
        }
        if (
          hasExplicitAllowlist &&
          authorizedSet !== undefined &&
          !authorizedSet.has(providerId) &&
          fallbackSet?.has(providerId) !== true
        ) {
          throw new ProviderAuthorizationError(
            'provider_not_allowed',
            'Attempted fallback provider is outside the application allowlist.',
            403,
            input.providerPolicyVersion ?? null,
          );
        }
        attempted.push(providerId);

        try {
          const response = await provider.complete({
            ...input,
            preferredProvider: providerId,
          });
          cooldownUntil.delete(providerId);
          const fallbackUsed =
            i > 0 ||
            (rawOrder[0] !== undefined && rawOrder[0] !== providerId) ||
            (requested !== 'auto' && requested !== providerId) ||
            attempted.length > 1;
          input.onProviderSelected?.({
            providerId,
            fallbackUsed,
            attemptedProviders: attempted,
          });
          return response;
        } catch (err) {
          lastError = err;
          const retryable = err instanceof ProviderHttpError ? err.retryable : false;
          const nextId = order[i + 1];
          if (retryable && cooldownMs > 0) {
            cooldownUntil.set(providerId, Date.now() + cooldownMs);
          }
          if (!retryable || nextId === undefined || !allowFallback) {
            throw err;
          }
          if (hasExplicitAllowlist && fallbackSet?.has(nextId) !== true) {
            throw err;
          }
          options.logger?.warn(
            {
              requestId: input.requestId,
              fromProvider: providerId,
              toProvider: nextId,
              statusCode: err instanceof ProviderHttpError ? err.statusCode : null,
            },
            'llm_provider_failover',
          );
        }
      }

      throw lastError instanceof Error ? lastError : new Error('No downstream LLM provider ready.');
    },

    listProviders(): ProvidersListResponse {
      const now = Date.now();
      const providers: ProviderStatusItem[] = LLM_PROVIDER_IDS.map((id) => {
        const instance = byId.get(id);
        if (instance === undefined) {
          return {
            id,
            configured: false,
            model: null,
            status: 'unconfigured' as const,
            cooldownUntil: null,
          };
        }
        const until = cooldownUntil.get(id) ?? 0;
        const cooling = until > now;
        return {
          id,
          configured: true,
          model: instance.defaultModel,
          status: cooling ? ('cooldown' as const) : ('available' as const),
          cooldownUntil: cooling ? new Date(until).toISOString() : null,
        };
      });
      return {
        defaultProvider: defaultPref,
        providers,
      };
    },
  };
}
