import os from 'node:os';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { inspectChatMessages, inspectText, PiiInspectionPool } from '@vajra/pii-engine';

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round((sorted[idx] ?? 0) * 100) / 100;
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

function makeFiller(targetBytes: number): string {
  const chunk =
    'Support summary: order confirmed for customer inquiry without sensitive values present. ';
  return chunk.repeat(Math.ceil(targetBytes / chunk.length)).slice(0, targetBytes);
}

function makeDensePii(targetBytes: number): string {
  const chunk =
    'PAN ABCPZ1234K email user@example.test phone 9876543210 IFSC HDFC0001234 UPI rahul@okaxis. ';
  return chunk.repeat(Math.ceil(targetBytes / chunk.length)).slice(0, targetBytes);
}

function makeAdversarial(targetBytes: number): string {
  const unit = 'AAAAA-1111-A 9999-8888-7777 foo.bar+1@sub-domain.co.in 0\u200B1\u200C2 ';
  return unit.repeat(Math.ceil(targetBytes / unit.length)).slice(0, targetBytes);
}

function makeShortMessages(count: number): { role: 'user'; content: string }[] {
  return Array.from({ length: count }, (_, i) => ({
    role: 'user' as const,
    content: `Msg ${String(i)}: please check ticket ${String(1000 + i)} for PAN ABCPZ1234K.`,
  }));
}

interface ScenarioResult {
  readonly id: string;
  readonly coldMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly p99Ms: number;
  readonly iterations: number;
}

const scenarios = [
  {
    id: '1kb_ascii_clean',
    iterations: 50,
    run: (s: string) => inspectText(s),
    input: makeFiller(1_024),
  },
  {
    id: '10kb_ascii_clean',
    iterations: 30,
    run: (s: string) => inspectText(s),
    input: makeFiller(10_240),
  },
  {
    id: '70kb_ascii_clean',
    iterations: 20,
    run: (s: string) => inspectText(s),
    input: makeFiller(70_000),
  },
  {
    id: '100kb_ascii_max',
    iterations: 15,
    run: (s: string) => inspectText(s),
    input: makeFiller(100_000),
  },
  {
    id: '70kb_dense_pii',
    iterations: 15,
    run: (s: string) => inspectText(s),
    input: makeDensePii(70_000),
  },
  {
    id: '70kb_adversarial_zw',
    iterations: 15,
    run: (s: string) => inspectText(s),
    input: makeAdversarial(70_000),
  },
  {
    id: '70kb_unicode_devanagari',
    iterations: 15,
    run: (s: string) => inspectText(s),
    input: 'मेरा नंबर ९८७६५४३२१० है। ' + makeFiller(69_900),
  },
];

const scenarioResults: ScenarioResult[] = [];
for (const sc of scenarios) {
  const coldStart = nowMs();
  sc.run(sc.input);
  const coldMs = Math.round((nowMs() - coldStart) * 100) / 100;
  const samples: number[] = [];
  for (let i = 0; i < sc.iterations; i += 1) {
    const t0 = nowMs();
    sc.run(sc.input);
    samples.push(nowMs() - t0);
  }
  samples.sort((a, b) => a - b);
  scenarioResults.push({
    id: sc.id,
    coldMs,
    p50Ms: percentile(samples, 50),
    p95Ms: percentile(samples, 95),
    p99Ms: percentile(samples, 99),
    iterations: sc.iterations,
  });
}

const short200 = makeShortMessages(200);
const shortCold0 = nowMs();
inspectChatMessages(short200);
const shortColdMs = Math.round((nowMs() - shortCold0) * 100) / 100;
const shortSamples: number[] = [];
for (let i = 0; i < 15; i += 1) {
  const t0 = nowMs();
  inspectChatMessages(short200);
  shortSamples.push(nowMs() - t0);
}
shortSamples.sort((a, b) => a - b);
scenarioResults.push({
  id: '200_short_messages',
  coldMs: shortColdMs,
  p50Ms: percentile(shortSamples, 50),
  p95Ms: percentile(shortSamples, 95),
  p99Ms: percentile(shortSamples, 99),
  iterations: 15,
});

// Concurrent event-loop delay benchmark using bounded PiiInspectionPool (8x 70 KB dense PII).
const dense70k = makeDensePii(70_000);
const pool = new PiiInspectionPool({ size: 2, maxQueueSize: 16, taskTimeoutMs: 2_000 });
const hPool = monitorEventLoopDelay({ resolution: 5 });
hPool.enable();
const poolStart = nowMs();
let maxQueuedObserved = 0;
const poolJobs = Array.from({ length: 8 }, () => {
  const p = pool.inspectText(dense70k);
  const q = pool.getStats().queuedTasks;
  if (q > maxQueuedObserved) maxQueuedObserved = q;
  return p;
});
await Promise.all(poolJobs);
await new Promise((r) => setTimeout(r, 20));
hPool.disable();
const poolTotalMs = Math.round((nowMs() - poolStart) * 100) / 100;
const poolStats = pool.getStats();
await pool.close();

// Synchronous main-thread comparison (8x 70 KB dense PII).
const hSync = monitorEventLoopDelay({ resolution: 5 });
hSync.enable();
const syncStart = nowMs();
await Promise.all(
  Array.from({ length: 8 }, async () => {
    await new Promise((r) => setImmediate(r));
    return inspectText(dense70k).findings.length;
  }),
);
await new Promise((r) => setTimeout(r, 20));
hSync.disable();
const syncTotalMs = Math.round((nowMs() - syncStart) * 100) / 100;

const dense70kResult = scenarioResults.find((r) => r.id === '70kb_dense_pii');
const ascii70kResult = scenarioResults.find((r) => r.id === '70kb_ascii_clean');
const poolEldP95Ms = Math.round((hPool.percentile(95) / 1e6) * 100) / 100;
const syncEldP95Ms = Math.round((hSync.percentile(95) / 1e6) * 100) / 100;
const timeoutRate =
  poolStats.completedTasks + poolStats.failedTasks > 0
    ? poolStats.timedOutTasks / (poolStats.completedTasks + poolStats.failedTasks)
    : 0;

// Conservative regression gates pinned to documented baseline (pre-opt: 70kb dense p95=376.5ms,
// 70kb clean p95=94.81ms, sync 8x ELD p95=1413.48ms).
const violations: string[] = [];
if ((dense70kResult?.p95Ms ?? 9999) > 150) {
  violations.push(`70kb_dense_pii p95Ms=${String(dense70kResult?.p95Ms)} > 150`);
}
if ((ascii70kResult?.p95Ms ?? 9999) > 40) {
  violations.push(`70kb_ascii_clean p95Ms=${String(ascii70kResult?.p95Ms)} > 40`);
}
if (poolEldP95Ms > 100) {
  violations.push(`pool eventLoopDelayP95Ms=${String(poolEldP95Ms)} > 100`);
}
if (timeoutRate > 0) {
  violations.push(`pool timeoutRate=${String(timeoutRate)} > 0`);
}

console.log(
  JSON.stringify(
    {
      env: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        cpuModel: os.cpus()[0]?.model ?? 'unknown',
        cpuCount: os.cpus().length,
      },
      scenarios: scenarioResults,
      concurrency8x70kbDense: {
        syncMainThread: {
          totalMs: syncTotalMs,
          throughputReqPerSec: Math.round((8 / (syncTotalMs / 1000)) * 100) / 100,
          eventLoopDelayP95Ms: syncEldP95Ms,
          eventLoopDelayMaxMs: Math.round((hSync.max / 1e6) * 100) / 100,
        },
        workerPoolSize2: {
          totalMs: poolTotalMs,
          throughputReqPerSec: Math.round((8 / (poolTotalMs / 1000)) * 100) / 100,
          eventLoopDelayP95Ms: poolEldP95Ms,
          eventLoopDelayMaxMs: Math.round((hPool.max / 1e6) * 100) / 100,
          maxQueuedObserved,
          timeoutRate,
          stats: poolStats,
        },
      },
      memoryRssMb: Math.round((process.memoryUsage().rss / (1024 * 1024)) * 100) / 100,
      gate: { passed: violations.length === 0, violations },
    },
    null,
    2,
  ),
);

if (violations.length > 0) {
  process.exitCode = 1;
}
