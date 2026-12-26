import { runPiiV4Benchmark } from '../evals/pii-v4-benchmark.js';

const report = await runPiiV4Benchmark();
console.log(JSON.stringify(report, null, 2));

if (report.splitFamilyOverlapCount > 0 || report.splitNameInFamilyIdCount > 0) {
  console.error(
    `Corpus v4 family integrity failed: overlap=${String(report.splitFamilyOverlapCount)}, splitNameInId=${String(report.splitNameInFamilyIdCount)}`,
  );
  process.exitCode = 1;
}

for (const { split, gateway: g } of Object.values(report.splits)) {
  if (
    g.totalCases === 0 ||
    g.egressLeakCount ||
    g.blockedRequestsReachingProvider ||
    g.falseAllowCount ||
    g.redactionPreserveFailureCount ||
    g.error503Count ||
    g.totalCases - g.exactInRangeCount > (split === 'validation' ? 1 : 0)
  ) {
    console.error('Gateway regression in', split, g);
    process.exitCode = 1;
  }
}
