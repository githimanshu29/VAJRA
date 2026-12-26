import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import {
  cortexCassetteSchema,
  createCassetteReplayAdapter,
  createDeterministicCortexAdapter,
  createFailoverCortexAdapter,
  createOpenAiCompatibleCortexAdapter,
  createRecordingCortexAdapter,
  DEFAULT_CORTEX_PROMPT_VERSION,
  loadLiveCortexConfigFromEnv,
  type CortexCassette,
  type CortexCassetteEntry,
  type NamedCortexAdapter,
} from '@vajra/cortex';
import { runThreeArmCortexComparison } from '../evals/cortex-three-arm.js';

try {
  process.loadEnvFile(path.resolve(process.cwd(), '.env'));
} catch (err) {
  if (!(typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT')) {
    throw err;
  }
}

const CASSETTE_PATH = path.resolve(
  import.meta.dirname,
  '../datasets/cassettes/cortex-eval-v1.synthetic.cassette.json',
);

const modeArg = process.argv.find((arg) => arg.startsWith('--mode='))?.slice('--mode='.length);
const mode = modeArg ?? process.argv[2] ?? 'deterministic';
// Take the last --delay-ms flag so callers can override the package.json default.
const delayArgs = process.argv.filter((arg) => arg.startsWith('--delay-ms='));
const lastDelayArg = delayArgs[delayArgs.length - 1];
const parsedDelayMs =
  lastDelayArg !== undefined ? Number(lastDelayArg.slice('--delay-ms='.length)) : 0;
const delayMs =
  Number.isFinite(parsedDelayMs) && parsedDelayMs >= 0 && parsedDelayMs <= 60_000
    ? Math.trunc(parsedDelayMs)
    : 0;

const deriveDeterministicCaseKey = (ctx: {
  readonly state: {
    readonly baseDecision: string;
    readonly baseReasonCode: string;
    readonly totalCharLength: number;
    readonly obfuscationDetected: boolean;
    readonly consentSummary: { readonly hasActiveConsent: boolean | null };
    readonly findingSummaries: ReadonlyArray<{
      readonly entityType: string;
      readonly validationStatus: string;
      readonly confidenceTier: string;
    }>;
  };
}): string => {
  const findings = ctx.state.findingSummaries
    .map((f) => `${f.entityType}:${f.validationStatus}:${f.confidenceTier}`)
    .join('|');
  return [
    ctx.state.baseDecision,
    ctx.state.baseReasonCode,
    String(ctx.state.totalCharLength),
    String(ctx.state.obfuscationDetected),
    String(ctx.state.consentSummary.hasActiveConsent),
    findings,
  ].join('::');
};

if (mode === 'record-synthetic-fixture') {
  const entryMap = new Map<string, CortexCassetteEntry>();
  const base = createDeterministicCortexAdapter();
  const recorder = createRecordingCortexAdapter({
    inner: base,
    source: 'synthetic_fixture',
    promptVersion: 'cortex-prompts-v1.0.0',
    caseIdProvider: (ctx) => deriveDeterministicCaseKey(ctx),
    onRecord: (entry) => {
      entryMap.set(`${entry.caseId}::${entry.agentId}`, entry);
    },
  });
  await runThreeArmCortexComparison({ source: 'deterministic', adapter: recorder });
  const entries = [...entryMap.values()];
  const cassette: CortexCassette = {
    cassetteVersion: '1.0.0',
    source: 'synthetic_fixture',
    recordedAt: new Date().toISOString(),
    provider: base.adapterId,
    model: `${base.adapterId}@${base.adapterVersion}`,
    promptVersion: 'cortex-prompts-v1.0.0',
    entries,
  };
  await mkdir(path.dirname(CASSETTE_PATH), { recursive: true });
  await writeFile(CASSETTE_PATH, `${JSON.stringify(cassette, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ recorded: true, entries: entries.length, path: CASSETTE_PATH }));
} else if (mode === 'deterministic' || mode === 'compare') {
  const report = await runThreeArmCortexComparison({
    source: 'deterministic',
    adapter: createDeterministicCortexAdapter(),
    experimentId: 'cortex-three-arm-deterministic',
  });
  console.log(JSON.stringify(report, null, 2));
  if (
    report.tracePiiLeakCount ||
    report.arms.multiAgent.successfulExactRate !== 1 ||
    Object.values(report.arms).some((arm) => arm.relaxationsBelowBase || arm.failureCount)
  ) {
    process.exitCode = 1;
  }
} else if (mode === 'replay') {
  const raw = JSON.parse(await readFile(CASSETTE_PATH, 'utf8')) as unknown;
  const cassette = cortexCassetteSchema.parse(raw);
  const replayAdapter = createCassetteReplayAdapter({
    cassette,
    caseIdProvider: (ctx) => deriveDeterministicCaseKey(ctx),
  });
  const report = await runThreeArmCortexComparison({
    source: 'cassette_replay',
    adapter: replayAdapter,
    experimentId: 'cortex-three-arm-replay',
  });
  console.log(JSON.stringify(report, null, 2));
  if (
    report.tracePiiLeakCount ||
    report.arms.multiAgent.successfulExactRate !== 1 ||
    Object.values(report.arms).some((arm) => arm.relaxationsBelowBase || arm.failureCount)
  )
    process.exitCode = 1;
} else if (mode === 'live') {
  const liveCfg = loadLiveCortexConfigFromEnv();
  if (liveCfg !== null) {
    const adapter = createOpenAiCompatibleCortexAdapter(liveCfg);
    const report = await runThreeArmCortexComparison({
      source: 'live',
      adapter,
      inputCostPer1kUsd: liveCfg.inputCostPer1kUsd,
      outputCostPer1kUsd: liveCfg.outputCostPer1kUsd,
      experimentId: `live-${liveCfg.model}`,
      budget: { maxWallClockMs: 20_000, maxRetries: 1, maxTokens: 8_192 },
      delayMs,
      onProgress: (msg) => {
        console.error(`[eval:cortex:live] ${msg}`);
      },
    });
    console.log(JSON.stringify(report, null, 2));
  } else {
    const failoverAdapters: NamedCortexAdapter[] = [];
    const promptVersion = process.env['CORTEX_LLM_PROMPT_VERSION'] ?? DEFAULT_CORTEX_PROMPT_VERSION;
    if (process.env['GROQ_API_KEY']) {
      failoverAdapters.push({
        id: 'groq',
        adapter: createOpenAiCompatibleCortexAdapter({
          baseUrl: process.env['GROQ_BASE_URL'] ?? 'https://api.groq.com/openai/v1',
          apiKey: process.env['GROQ_API_KEY'],
          model: process.env['GROQ_MODEL'] ?? 'qwen/qwen3.8-27b',
          promptVersion,
          timeoutMs: Number(process.env['LLM_PROVIDER_TIMEOUT_MS'] ?? '15000'),
        }),
      });
    }
    if (process.env['GEMINI_API_KEY']) {
      failoverAdapters.push({
        id: 'gemini',
        adapter: createOpenAiCompatibleCortexAdapter({
          baseUrl:
            process.env['GEMINI_BASE_URL'] ??
            'https://generativelanguage.googleapis.com/v1beta/openai/',
          apiKey: process.env['GEMINI_API_KEY'],
          model: process.env['GEMINI_MODEL'] ?? 'gemini-2.5-flash',
          promptVersion,
          timeoutMs: Number(process.env['LLM_PROVIDER_TIMEOUT_MS'] ?? '15000'),
        }),
      });
    }
    if (failoverAdapters.length === 0) {
      console.error(
        'Live Cortex evaluation skipped: set GROQ_API_KEY / GEMINI_API_KEY (or CORTEX_LLM_API_KEY + CORTEX_LLM_MODEL) in .env to run live evaluation. No live metrics were fabricated.',
      );
      process.exitCode = 1;
    } else {
      let failoverCount = 0;
      const adapter = createFailoverCortexAdapter({
        adapters: failoverAdapters,
        cooldownMs: Number(process.env['LLM_FAILOVER_COOLDOWN_MS'] ?? '60000'),
        onFailover: (ev) => {
          failoverCount += 1;
          console.error(
            `[eval:cortex:live] failover #${String(failoverCount)} ${ev.fromProvider}->${ev.toProvider} (${ev.reason})`,
          );
        },
      });
      if (delayMs > 0) {
        console.error(
          `[eval:cortex:live] pacing enabled: interCaseDelayMs=${String(delayMs)}, interArmDelayMs=${String(Math.floor(delayMs / 2))}`,
        );
      }
      const report = await runThreeArmCortexComparison({
        source: 'live',
        adapter,
        inputCostPer1kUsd: 0,
        outputCostPer1kUsd: 0,
        experimentId: `live-${failoverAdapters.map((a) => a.id).join('-')}`,
        budget: { maxWallClockMs: 20_000, maxRetries: 1, maxTokens: 8_192 },
        delayMs,
        onProgress: (msg) => {
          console.error(`[eval:cortex:live] ${msg}`);
        },
      });
      console.error(`[eval:cortex:live] totalFailovers=${String(failoverCount)}`);
      console.log(JSON.stringify(report, null, 2));
    }
  }
} else {
  console.error(`Unknown mode: ${mode}. Use deterministic | replay | live | compare.`);
  process.exitCode = 1;
}
