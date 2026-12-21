import type {
  ChatCompletionResponse,
  LlmProvider,
  ProviderChatCompletionPayload,
  ProviderCompletionInput,
} from '@vajra/shared-types';

export interface CapturedOutboundCall {
  readonly callIndex: number;
  readonly capturedAt: string;
  readonly requestId: string;
  readonly decisionId: string;
  readonly endpoint: string;
  readonly payload: ProviderChatCompletionPayload;
}

export interface RecordingMockProviderOptions {
  readonly providerId?: string | undefined;
  readonly responseText?: string | undefined;
  readonly shouldFailWith?: Error | undefined;
  readonly customResponse?: ChatCompletionResponse | undefined;
}

export interface RecordingMockProvider extends LlmProvider {
  getCalls(): readonly CapturedOutboundCall[];
  getCallCount(): number;
  reset(): void;
}

/**
 * In-memory recording mock LLM provider for tests and ShieldBench.
 * Deep-clones every outbound payload so post-hoc assertions inspect the exact
 * data that crossed the gateway-to-provider boundary.
 */
export function createRecordingMockProvider(
  options: RecordingMockProviderOptions = {},
): RecordingMockProvider {
  const providerId = options.providerId ?? 'recording-mock-provider';
  const calls: CapturedOutboundCall[] = [];

  return {
    providerId,

    complete(input: ProviderCompletionInput): Promise<ChatCompletionResponse> {
      calls.push({
        callIndex: calls.length,
        capturedAt: new Date().toISOString(),
        requestId: input.requestId,
        decisionId: input.decisionId,
        endpoint: input.endpoint,
        payload: structuredClone(input.payload),
      });

      if (options.shouldFailWith !== undefined) {
        return Promise.reject(options.shouldFailWith);
      }

      if (options.customResponse !== undefined) {
        return Promise.resolve(structuredClone(options.customResponse));
      }

      return Promise.resolve({
        id: `mock-cmpl-${String(calls.length)}`,
        object: 'chat.completion',
        created: Math.floor(Date.now() / 1000),
        model: input.payload.model,
        choices: [
          {
            index: 0,
            message: {
              role: 'assistant',
              content: options.responseText ?? 'synthetic-mock-response',
            },
            finish_reason: 'stop',
          },
        ],
        usage: {
          prompt_tokens: 10,
          completion_tokens: 5,
          total_tokens: 15,
        },
      });
    },

    getCalls(): readonly CapturedOutboundCall[] {
      return structuredClone(calls);
    },

    getCallCount(): number {
      return calls.length;
    },

    reset(): void {
      calls.length = 0;
    },
  };
}
