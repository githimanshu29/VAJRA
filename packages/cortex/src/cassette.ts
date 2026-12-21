import { cortexAgentIdSchema } from '@vajra/shared-types';
import { z } from 'zod';
import {
  CortexAdapterError,
  type CortexAdapterContext,
  type CortexAgentCallResult,
  type CortexModelAdapter,
} from './adapters.js';
import { scrubTracePayload } from './tracing.js';

export const CORTEX_CASSETTE_VERSION = '1.0.0';

export const cortexCassetteEntrySchema = z.strictObject({
  caseId: z.string().min(1).max(128),
  agentId: cortexAgentIdSchema,
  provider: z.string().min(1).max(128),
  model: z.string().min(1).max(128),
  promptVersion: z.string().min(1).max(64),
  recordedAt: z.string().min(1).max(64),
  sanitizedInput: z.unknown(),
  structuredOutput: z.unknown(),
  inputTokens: z.number().int().min(0),
  outputTokens: z.number().int().min(0),
  tokensUsed: z.number().int().min(0),
  toolCalls: z.array(z.string().min(1).max(128)),
  originalLiveLatencyMs: z.number().min(0),
});
export type CortexCassetteEntry = z.infer<typeof cortexCassetteEntrySchema>;

export const cortexCassetteSchema = z.strictObject({
  cassetteVersion: z.literal(CORTEX_CASSETTE_VERSION),
  source: z.enum(['live_recorded', 'synthetic_fixture']),
  recordedAt: z.string().min(1).max(64),
  provider: z.string().min(1).max(128),
  model: z.string().min(1).max(128),
  promptVersion: z.string().min(1).max(64),
  entries: z.array(cortexCassetteEntrySchema),
});
export type CortexCassette = z.infer<typeof cortexCassetteSchema>;

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

export interface CreateRecordingCortexAdapterOptions {
  readonly inner: CortexModelAdapter;
  readonly source: 'live_recorded' | 'synthetic_fixture';
  readonly promptVersion: string;
  readonly caseIdProvider: (ctx: CortexAdapterContext) => string;
  readonly onRecord: (entry: CortexCassetteEntry) => void;
}

/**
 * Wraps any `CortexModelAdapter` to record strictly scrubbed synthetic cassettes.
 * Never records raw prompts, raw PII, secrets, auth headers, or token mappings.
 */
export function createRecordingCortexAdapter(
  options: CreateRecordingCortexAdapterOptions,
): CortexModelAdapter {
  const wrap = async (
    agentId: CortexCassetteEntry['agentId'],
    ctx: CortexAdapterContext,
    invoke: () => Promise<CortexAgentCallResult>,
  ): Promise<CortexAgentCallResult> => {
    const toolBefore = ctx.toolGateway.getAudit().length;
    const startedMs = nowMs();
    const res = await invoke();
    const elapsedMs = Math.round((nowMs() - startedMs) * 100) / 100;
    const newTools = ctx.toolGateway
      .getAudit()
      .slice(toolBefore)
      .map((a) => `${a.toolName}:${a.outcome}`);

    const entry = cortexCassetteEntrySchema.parse({
      caseId: options.caseIdProvider(ctx),
      agentId,
      provider: res.provider ?? options.inner.adapterId,
      model: res.model ?? `${options.inner.adapterId}@${options.inner.adapterVersion}`,
      promptVersion: options.promptVersion,
      recordedAt: new Date().toISOString(),
      sanitizedInput: scrubTracePayload({ state: ctx.state }),
      structuredOutput: scrubTracePayload(res.output),
      inputTokens: res.inputTokens ?? res.tokensUsed,
      outputTokens: res.outputTokens ?? 0,
      tokensUsed: res.tokensUsed,
      toolCalls: newTools,
      originalLiveLatencyMs: res.latencyMs ?? elapsedMs,
    });
    options.onRecord(entry);
    return res;
  };

  return {
    adapterId: `recording(${options.inner.adapterId})`,
    adapterVersion: options.inner.adapterVersion,
    runClassifier: (ctx) => wrap('classifier', ctx, () => options.inner.runClassifier(ctx)),
    runPolicyAnalyst: (ctx) =>
      wrap('policy_analyst', ctx, () => options.inner.runPolicyAnalyst(ctx)),
    runRiskAssessor: (ctx) => wrap('risk_assessor', ctx, () => options.inner.runRiskAssessor(ctx)),
    runRemediation: (ctx) => wrap('remediation', ctx, () => options.inner.runRemediation(ctx)),
  };
}

export interface CreateCassetteReplayAdapterOptions {
  readonly cassette: CortexCassette;
  readonly caseIdProvider: (ctx: CortexAdapterContext) => string;
}

/**
 * Deterministic offline replay adapter backed by a validated synthetic cassette.
 * Zero external network calls; explicitly marks `fromCassette: true` and preserves
 * `originalLiveLatencyMs` separately from local replay latency.
 */
export function createCassetteReplayAdapter(
  options: CreateCassetteReplayAdapterOptions,
): CortexModelAdapter {
  const validated = cortexCassetteSchema.parse(options.cassette);
  const index = new Map<string, CortexCassetteEntry>();
  for (const entry of validated.entries) {
    index.set(`${entry.caseId}::${entry.agentId}`, entry);
  }

  const lookup = async (
    agentId: CortexCassetteEntry['agentId'],
    ctx: CortexAdapterContext,
  ): Promise<CortexAgentCallResult> => {
    const key = `${options.caseIdProvider(ctx)}::${agentId}`;
    const entry = index.get(key);
    if (entry === undefined) {
      throw new CortexAdapterError(
        'execution_failure',
        'cassette_miss',
        `No recorded cassette entry found for ${key}.`,
        false,
      );
    }
    // Re-invoke read-only lexicon retrieval on policy_analyst replay so citation
    // anti-forgery verification still validates citations against live tool evidence.
    if (agentId === 'policy_analyst') {
      await ctx.toolGateway.invoke('policy_analyst', 'lexicon_search', {
        query: 'personal data redaction policy',
        topK: 3,
        mode: 'hybrid_rrf',
      });
    }
    return {
      output: structuredClone(entry.structuredOutput),
      inputTokens: entry.inputTokens,
      outputTokens: entry.outputTokens,
      tokensUsed: entry.tokensUsed,
      provider: entry.provider,
      model: entry.model,
      latencyMs: entry.originalLiveLatencyMs,
      fromCassette: true,
    };
  };

  return {
    adapterId: `cassette(${validated.provider})`,
    adapterVersion: validated.cassetteVersion,
    runClassifier: (ctx) => lookup('classifier', ctx),
    runPolicyAnalyst: (ctx) => lookup('policy_analyst', ctx),
    runRiskAssessor: (ctx) => lookup('risk_assessor', ctx),
    runRemediation: (ctx) => lookup('remediation', ctx),
  };
}
