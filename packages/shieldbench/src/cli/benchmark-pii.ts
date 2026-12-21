import { evaluatePiiBaselines, loadPiiBaselines } from '../evals/baseline-gates.js';
import { runPiiBenchmark } from '../evals/pii-benchmark.js';
import { runPiiV2Benchmark } from '../evals/pii-v2-benchmark.js';

const v1 = runPiiBenchmark();
const v2 = runPiiV2Benchmark();
const baseline = await loadPiiBaselines();
const baselineGate = evaluatePiiBaselines(v1, v2, baseline);

console.log(JSON.stringify({ v1, v2, baselineGate }, null, 2));

if (!baselineGate.passed) {
  for (const violation of baselineGate.violations) {
    console.error(`PII baseline violation: ${violation}`);
  }
  process.exitCode = 1;
}
