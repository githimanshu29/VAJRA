import type { ChatCompletionRequest, ChatCompletionResponse } from './chat.js';

export interface ProviderCompletionInput {
  readonly requestId: string;
  readonly decisionId: string;
  readonly endpoint: string;
  readonly payload: ChatCompletionRequest;
}

export interface LlmProvider {
  readonly providerId: string;
  complete(input: ProviderCompletionInput): Promise<ChatCompletionResponse>;
}
