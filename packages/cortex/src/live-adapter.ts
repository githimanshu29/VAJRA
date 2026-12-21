import { z } from 'zod';
import {
  CortexAdapterError,
  type CortexAdapterContext,
  type CortexAgentCallResult,
  type CortexModelAdapter,
  type CortexRemediationContext,
} from './adapters.js';
import { scrubTracePayload } from './tracing.js';

export const DEFAULT_CORTEX_PROMPT_VERSION = 'cortex-prompts-v1.0.0';

export interface LiveCortexConfig {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly model: string;
  readonly promptVersion: string;
  readonly timeoutMs: number;
  readonly inputCostPer1kUsd?: number | undefined;
  readonly outputCostPer1kUsd?: number | undefined;
}

export interface CreateOpenAiCompatibleCortexAdapterOptions extends LiveCortexConfig {
  readonly fetchImpl?: typeof fetch | undefined;
}

const openAiChatResponseSchema = z.object({
  model: z.string().optional(),
  choices: z
    .array(
      z.object({
        message: z.object({
          content: z.string().nullable().optional(),
        }),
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

/**
 * Loads live LLM adapter settings from environment variables.
 * Returns `null` when API key or model is absent so offline CI and tests never
 * silently pretend to run live LLM inference.
 */
export function loadLiveCortexConfigFromEnv(
  env: Record<string, string | undefined> = process.env,
): LiveCortexConfig | null {
  const apiKey = env['CORTEX_LLM_API_KEY']?.trim();
  const model = env['CORTEX_LLM_MODEL']?.trim();
  if (apiKey === undefined || apiKey.length === 0 || model === undefined || model.length === 0) {
    return null;
  }
  const baseUrl = (env['CORTEX_LLM_BASE_URL']?.trim() ?? 'https://api.openai.com/v1').replace(
    /\/+$/,
    '',
  );
  const timeoutRaw = Number(env['CORTEX_LLM_TIMEOUT_MS'] ?? '8000');
  const timeoutMs =
    Number.isFinite(timeoutRaw) && timeoutRaw >= 100 && timeoutRaw <= 60_000
      ? Math.trunc(timeoutRaw)
      : 8_000;
  const inputCostRaw = Number(env['CORTEX_LLM_INPUT_COST_PER_1K']);
  const outputCostRaw = Number(env['CORTEX_LLM_OUTPUT_COST_PER_1K']);

  return {
    baseUrl,
    apiKey,
    model,
    promptVersion: env['CORTEX_LLM_PROMPT_VERSION']?.trim() ?? DEFAULT_CORTEX_PROMPT_VERSION,
    timeoutMs,
    ...(Number.isFinite(inputCostRaw) && inputCostRaw >= 0
      ? { inputCostPer1kUsd: inputCostRaw }
      : {}),
    ...(Number.isFinite(outputCostRaw) && outputCostRaw >= 0
      ? { outputCostPer1kUsd: outputCostRaw }
      : {}),
  };
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

function combineAbortSignals(
  callerSignal: AbortSignal | undefined,
  timeoutMs: number,
): { readonly signal: AbortSignal; readonly cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error('timeout'));
  }, timeoutMs);

  const onCallerAbort = (): void => {
    controller.abort(new Error('caller_aborted'));
  };
  if (callerSignal !== undefined) {
    if (callerSignal.aborted) {
      clearTimeout(timer);
      controller.abort(new Error('caller_aborted'));
    } else {
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      callerSignal?.removeEventListener('abort', onCallerAbort);
    },
  };
}

const SYSTEM_PROMPTS: Readonly<
  Record<'classifier' | 'policy_analyst' | 'risk_assessor' | 'remediation', string>
> = {
  classifier:
    'You are VAJRA Cortex Classifier. Output ONLY a strict JSON object with EXACT keys and NO extra keys: {"agentId":"classifier","taskCategory":"general_query|customer_support|kyc_verification|financial_query|ambiguous_evasion|restricted_data","inferredPurposeFit":"aligned|unspecified|mismatch","sensitivityLevel":"low|high|restricted","confidence":0.9,"rationaleCodes":["short_code"]}. Pick exactly one enum value for taskCategory, inferredPurposeFit, and sensitivityLevel. Never invent PII or suggest weakening policy.',
  policy_analyst:
    'You are VAJRA Cortex Policy Analyst. Output ONLY a strict JSON object with EXACT keys and NO extra keys: {"agentId":"policy_analyst","citations":[{"chunkId":"<uuid>","versionId":"<uuid>","sourceHash":"<64-hex>","quote":"<exact substring>"}],"applicableRuleTags":["rule_tag"],"summaryCode":"policy_evidence_attached","confidence":0.85}. If retrievedEvidence.passages is empty, return "citations":[]. Cite ONLY exact passages from retrievedEvidence.passages.',
  risk_assessor:
    'You are VAJRA Cortex Risk Assessor. Output ONLY a strict JSON object with EXACT keys and NO extra keys: {"agentId":"risk_assessor","riskScore":0.4,"riskLevel":"low|medium|high|critical","riskFactors":["factor_code"],"recommendedDecision":"ALLOW_UNMODIFIED|ALLOW_REDACTED|REQUIRE_HUMAN_APPROVAL|BLOCK"}. Pick one enum value for riskLevel and recommendedDecision. Treat missing consent per registered purpose (not_required=0 risk; withdrawn/expired on actionable or evasive PII increases risk). Bare uncued possible invalid candidates stay low risk. Never relax baseDecision.',
  remediation:
    'You are VAJRA Cortex Remediation Agent. Output ONLY a strict JSON object with EXACT keys and NO extra keys: {"agentId":"remediation","recommendedDecision":"ALLOW_UNMODIFIED|ALLOW_REDACTED|REQUIRE_HUMAN_APPROVAL|BLOCK","proposedActions":["allow_as_is|redact_actionable_pii|request_human_review|block_request|escalate_obfuscation"],"ruleIds":["rule_id"],"rationaleCodes":["short_code"],"requiresHumanApproval":false}. Pick only allowed enum values in proposedActions (1 to 8 items). Never relax baseDecision.',
};

/**
 * Vendor-independent OpenAI-compatible HTTP JSON adapter.
 * Sends strictly sanitized metadata (`scrubTracePayload`), never raw prompts,
 * raw PII, secrets, or Vault token mappings. Every output is returned raw for
 * downstream Zod validation before reaching Warden.
 */
export function createOpenAiCompatibleCortexAdapter(
  options: CreateOpenAiCompatibleCortexAdapterOptions,
): CortexModelAdapter {
  const fetchFn = options.fetchImpl ?? fetch;
  const endpoint = `${options.baseUrl.replace(/\/+$/, '')}/chat/completions`;

  const callModel = async (
    agentId: keyof typeof SYSTEM_PROMPTS,
    ctx: CortexAdapterContext,
    extraContext: Record<string, unknown>,
  ): Promise<CortexAgentCallResult> => {
    if (ctx.signal?.aborted === true) {
      throw new CortexAdapterError(
        'execution_failure',
        'caller_aborted',
        'Cortex model invocation aborted before dispatch.',
        false,
      );
    }

    const startedMs = nowMs();
    const sanitizedPayload = scrubTracePayload({
      promptVersion: options.promptVersion,
      agentId,
      state: ctx.state,
      ...extraContext,
      ...(ctx.repairHint !== undefined ? { repairHint: ctx.repairHint } : {}),
    });

    const body = JSON.stringify({
      model: options.model,
      temperature: 0,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: SYSTEM_PROMPTS[agentId] },
        { role: 'user', content: JSON.stringify(sanitizedPayload) },
      ],
    });

    const { signal, cleanup } = combineAbortSignals(ctx.signal, options.timeoutMs);
    let response: Response;
    try {
      response = await fetchFn(endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${options.apiKey}`,
        },
        body,
        signal,
      });
    } catch {
      cleanup();
      throw new CortexAdapterError(
        'execution_failure',
        signal.aborted ? 'provider_timeout_or_abort' : 'provider_network_error',
        'Live LLM request failed or timed out.',
        !signal.aborted,
      );
    } finally {
      cleanup();
    }

    if (response.status === 401 || response.status === 403) {
      throw new CortexAdapterError(
        'execution_failure',
        'provider_auth_error',
        `Live LLM provider rejected credentials (HTTP ${String(response.status)}).`,
        false,
      );
    }
    if (response.status === 429 || response.status >= 500) {
      throw new CortexAdapterError(
        'recoverable_model',
        `provider_http_${String(response.status)}`,
        `Live LLM provider returned transient HTTP ${String(response.status)}.`,
        true,
      );
    }
    if (!response.ok) {
      throw new CortexAdapterError(
        'execution_failure',
        `provider_http_${String(response.status)}`,
        `Live LLM provider returned HTTP ${String(response.status)}.`,
        false,
      );
    }

    let rawJson: unknown;
    try {
      rawJson = await response.json();
    } catch {
      throw new CortexAdapterError(
        'recoverable_model',
        'provider_invalid_json',
        'Live LLM HTTP body was not valid JSON.',
        true,
      );
    }

    const parsedEnvelope = openAiChatResponseSchema.safeParse(rawJson);
    const content = parsedEnvelope.success
      ? parsedEnvelope.data.choices[0]?.message.content
      : undefined;
    if (!parsedEnvelope.success || typeof content !== 'string' || content.trim().length === 0) {
      throw new CortexAdapterError(
        'recoverable_model',
        'provider_empty_content',
        'Live LLM returned missing or truncated content.',
        true,
      );
    }

    let output: unknown;
    try {
      output = JSON.parse(content);
    } catch {
      throw new CortexAdapterError(
        'recoverable_model',
        'invalid_structured_json',
        'Live LLM message content was not valid JSON.',
        true,
      );
    }

    const inputTokens = parsedEnvelope.data.usage?.prompt_tokens ?? 0;
    const outputTokens = parsedEnvelope.data.usage?.completion_tokens ?? 0;
    const totalTokens = parsedEnvelope.data.usage?.total_tokens ?? inputTokens + outputTokens;

    return {
      output,
      inputTokens,
      outputTokens,
      tokensUsed: totalTokens,
      provider: options.baseUrl,
      model: parsedEnvelope.data.model ?? options.model,
      latencyMs: Math.round((nowMs() - startedMs) * 100) / 100,
      fromCassette: false,
    };
  };

  return {
    adapterId: 'vajra-cortex-openai-compatible',
    adapterVersion: options.promptVersion,

    runClassifier: (ctx) => callModel('classifier', ctx, {}),

    async runPolicyAnalyst(ctx) {
      const entityTerms = [...new Set(ctx.state.findingSummaries.map((f) => f.entityType))];
      const searchRes = await ctx.toolGateway.invoke('policy_analyst', 'lexicon_search', {
        query:
          entityTerms.length > 0
            ? `personal data policy ${entityTerms.join(' ')}`
            : 'general privacy policy compliance',
        topK: 3,
        mode: 'hybrid_rrf',
      });
      return callModel('policy_analyst', ctx, {
        retrievedEvidence: searchRes.ok ? searchRes.data : { passages: [] },
      });
    },

    async runRiskAssessor(ctx) {
      let consentSummary = ctx.state.consentSummary;
      if (ctx.state.registeredPurpose !== null && ctx.state.dataPrincipalRef !== null) {
        const cRes = await ctx.toolGateway.invoke('risk_assessor', 'consent_lookup', {
          purpose: ctx.state.registeredPurpose,
        });
        if (cRes.ok) {
          consentSummary = cRes.data as typeof consentSummary;
        }
      }
      return callModel('risk_assessor', ctx, { consentSummary });
    },

    runRemediation: (ctx: CortexRemediationContext) =>
      callModel('remediation', ctx, {
        classifier: ctx.classifier,
        policyAnalyst: ctx.policyAnalyst,
        riskAssessor: ctx.riskAssessor,
      }),
  };
}
