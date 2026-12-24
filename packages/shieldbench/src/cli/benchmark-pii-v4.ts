import { runPiiV4Benchmark } from '../evals/pii-v4-benchmark.js';

const report = await runPiiV4Benchmark();
console.log(JSON.stringify(report, null, 2));

if (report.splitFamilyOverlapCount > 0 || report.splitNameInFamilyIdCount > 0) {
  console.error(
    `Corpus v4 family integrity failed: overlap=${String(report.splitFamilyOverlapCount)}, splitNameInId=${String(report.splitNameInFamilyIdCount)}`,
  );
  process.exitCode = 1;
}
