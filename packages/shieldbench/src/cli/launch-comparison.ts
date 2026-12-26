import { createOpenAiCompatibleCortexAdapter, DEFAULT_CORTEX_PROMPT_VERSION } from '@vajra/cortex';
import { CORTEX_EVAL_CORPUS_V1 } from '../datasets/cortex-eval-corpus-v1.js';
import { runThreeArmCortexComparison } from '../evals/cortex-three-arm.js';

// Synthetic-only, single provider, one pass. No repair, failover, redirects or implicit retries.
if (process.argv[2] !== '--live') throw new Error('Explicit --live required for paid inference.');
if (CORTEX_EVAL_CORPUS_V1.length !== 20)
  throw new Error('Revisit the launch budget for a changed dataset.');
process.loadEnvFile();
const apiKey = process.env['GROQ_API_KEY'];
const model = process.env['GROQ_MODEL'];
if (!apiKey || !model) throw new Error('Set GROQ_API_KEY and GROQ_MODEL.');
let attempts = 0;
let consecutiveErrors = 0;
const run = { stopped: false };
const statuses: Record<string, number> = {};
const count = (code: string) => {
  statuses[code] = (statuses[code] ?? 0) + 1;
};
const adapter = createOpenAiCompatibleCortexAdapter({
  baseUrl: 'https://api.groq.com/openai/v1',
  apiKey,
  model,
  promptVersion: DEFAULT_CORTEX_PROMPT_VERSION,
  timeoutMs: 15000,
  fetchImpl: async (url, init) => {
    if (run.stopped || attempts >= 100) throw new Error('Comparison stopped.');
    attempts++;
    try {
      const res = await fetch(url, init);
      count(String(res.status));
      if (res.ok) consecutiveErrors = 0;
      else consecutiveErrors++;
      if ([400, 401, 403, 404].includes(res.status) || consecutiveErrors >= 5) run.stopped = true;
      return res;
    } catch (err) {
      count('transport_error');
      if (++consecutiveErrors >= 3) run.stopped = true;
      throw err;
    }
  },
});
const report = await runThreeArmCortexComparison({
  source: 'live',
  adapter,
  experimentId: 'launch-single-provider',
  delayMs: 6000,
  budget: { maxRetries: 0, maxModelCalls: 4, maxTokens: 8192, maxWallClockMs: 20000 },
  onProgress: (label) => {
    if (run.stopped)
      throw new Error('Incomplete live comparison. ' + JSON.stringify({ attempts, statuses }));
    console.error(label, attempts, statuses);
  },
});
console.log(
  JSON.stringify({ provider: 'groq', model, attempts, statuses, maxRetries: 0, report }, null, 2),
);
if (
  run.stopped ||
  report.tracePiiLeakCount ||
  Object.values(report.arms).some((a) => a.relaxationsBelowBase || a.failureCount)
)
  process.exitCode = 1;
