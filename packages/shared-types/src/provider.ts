import { z } from 'zod';
import type { ChatCompletionResponse, ProviderChatCompletionPayload } from './chat.js';

export const LLM_PROVIDER_IDS = ['groq', 'gemini'] as const;
export const llmProviderIdSchema = z.enum(LLM_PROVIDER_IDS);
export type LlmProviderId = z.infer<typeof llmProviderIdSchema>;

export const PREFERRED_PROVIDERS = ['auto', 'groq', 'gemini'] as const;
export const preferredProviderSchema = z.enum(PREFERRED_PROVIDERS);
export type PreferredProvider = z.infer<typeof preferredProviderSchema>;

export const providerStatusItemSchema = z.strictObject({
  id: llmProviderIdSchema,
  configured: z.boolean(),
  model: z.string().min(1).nullable(),
  status: z.enum(['available', 'cooldown', 'unconfigured']),
  cooldownUntil: z.iso.datetime().nullable(),
});
export type ProviderStatusItem = z.infer<typeof providerStatusItemSchema>;

export const providersListResponseSchema = z.strictObject({
  defaultProvider: preferredProviderSchema,
  providers: z.array(providerStatusItemSchema),
});
export type ProvidersListResponse = z.infer<typeof providersListResponseSchema>;

export interface ProviderSelectionMeta {
  readonly providerId: string;
  readonly fallbackUsed: boolean;
  readonly attemptedProviders: readonly string[];
}

export interface ProviderCompletionInput {
  readonly requestId: string;
  readonly decisionId: string;
  readonly endpoint: string;
  readonly payload: ProviderChatCompletionPayload;
  readonly preferredProvider?: PreferredProvider | undefined;
  readonly allowFallback?: boolean | undefined;
  readonly onProviderSelected?: ((meta: ProviderSelectionMeta) => void) | undefined;
}

export interface LlmProvider {
  readonly providerId: string;
  complete(input: ProviderCompletionInput): Promise<ChatCompletionResponse>;
  listProviders?(): ProvidersListResponse;
}
