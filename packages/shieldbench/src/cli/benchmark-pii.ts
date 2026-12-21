import { runPiiBenchmark } from '../evals/pii-benchmark.js';

const report = runPiiBenchmark();
console.log(JSON.stringify(report, null, 2));
if (report.splitClusterOverlapCount > 0) {
  console.error(
    `Split leakage detected: ${String(report.splitClusterOverlapCount)} overlapping clusters.`,
  );
  process.exitCode = 1;
}
