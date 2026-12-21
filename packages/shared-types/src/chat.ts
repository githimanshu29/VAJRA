import { z } from 'zod';
import { preferredProviderSchema } from './provider.js';

/**
 * Supported OpenAI-compatible subset for POST /v1/chat/completions.
 * Unknown properties are rejected by strictObject so uninspected fields
 * cannot silently reach downstream providers.
 */
export const chatMessageRoleSchema = z.enum(['system', 'user', 'assistant']);

export type ChatMessageRole = z.infer<typeof chatMessageRoleSchema>;

export const chatMessageSchema = z.strictObject({
  role: chatMessageRoleSchema,
  content: z.string().min(1).max(32_000),
});

export type ChatMessage = z.infer<typeof chatMessageSchema>;

export const requestMetadataSchema = z.strictObject({
  purpose: z.string().min(1).max(128).optional(),
  policyTag: z.string().min(1).max(128).optional(),
  // Optional caller subject identifier — immediately transformed into a tenant-scoped
  // HMAC-SHA256 pseudonym (dp_v1_<64hex>) before persistence and stripped before egress.
  dataPrincipalRef: z.string().min(1).max(128).optional(),
  // Optional per-request LLM provider choice for UI selection; stripped before provider egress.
  preferredProvider: preferredProviderSchema.optional(),
  // Set false to prevent automatic failover to another provider when preferredProvider is exhausted.
  allowProviderFallback: z.boolean().optional(),
});

export type RequestMetadata = z.infer<typeof requestMetadataSchema>;

export const chatCompletionRequestSchema = z.strictObject({
  model: z.string().min(1).max(128),
  messages: z.array(chatMessageSchema).min(1).max(64),
  temperature: z.number().min(0).max(2).optional(),
  max_tokens: z.number().int().min(1).max(16_384).optional(),
  // Streaming is intentionally unsupported until output inspection is stable.
  stream: z.literal(false).optional(),
  metadata: requestMetadataSchema.optional(),
});

export type ChatCompletionRequest = z.infer<typeof chatCompletionRequestSchema>;

/**
 * Outbound provider payload schema — internal gateway `metadata` is strictly
 * stripped before crossing the provider boundary.
 */
export const providerChatCompletionPayloadSchema = chatCompletionRequestSchema.omit({
  metadata: true,
});

export type ProviderChatCompletionPayload = z.infer<typeof providerChatCompletionPayloadSchema>;

export const chatCompletionChoiceSchema = z.strictObject({
  index: z.number().int().min(0),
  message: z.strictObject({
    role: z.literal('assistant'),
    content: z.string(),
  }),
  finish_reason: z.enum(['stop', 'length', 'content_filter']),
});

export const chatCompletionUsageSchema = z.strictObject({
  prompt_tokens: z.number().int().min(0),
  completion_tokens: z.number().int().min(0),
  total_tokens: z.number().int().min(0),
});

export const chatCompletionResponseSchema = z.strictObject({
  id: z.string().min(1),
  object: z.literal('chat.completion'),
  created: z.number().int().min(0),
  model: z.string().min(1),
  choices: z.array(chatCompletionChoiceSchema).min(1),
  usage: chatCompletionUsageSchema,
});

export type ChatCompletionResponse = z.infer<typeof chatCompletionResponseSchema>;
