import { evaluatePiiBaselines, loadPiiBaselines } from '../evals/baseline-gates.js';
import { runPiiBenchmark } from '../evals/pii-benchmark.js';
import { runPiiV2Benchmark } from '../evals/pii-v2-benchmark.js';
import { runPiiV3Benchmark } from '../evals/pii-v3-benchmark.js';

const v1 = runPiiBenchmark();
const v2 = runPiiV2Benchmark();
const v3 = runPiiV3Benchmark();
const baseline = await loadPiiBaselines();
const v1v2Gate = evaluatePiiBaselines(v1, v2, baseline);

// Separate historical v1 policy-reclassified Devanagari/fullwidth fast-path deltas
// from genuine regressions (frozen v1 and pii-v2-baseline.json remain unmutated).
// Verified exact counts in frozen v1:
// - dev: 15 fast-path (5 fullwidth PAN, 5 Devanagari Aadhaar still BLOCK, 5 Devanagari phone)
//        => 10 decisionUnderRestrictionCount (fullwidth PAN + Devanagari phone -> ALLOW_REDACTED)
// - held_out: 10 fast-path (4 fullwidth PAN, 3 Devanagari Aadhaar still BLOCK, 3 Devanagari phone)
//        => 7 decisionUnderRestrictionCount (fullwidth PAN + Devanagari phone -> ALLOW_REDACTED)
const EXPECTED_RECLASSIFIED_V1_VIOLATIONS = new Set<string>([
  'v1.dev falseFastPathCount=15 > 0',
  'v1.dev decisionUnderRestrictionCount=10 > 0',
  'v1.heldOut falseFastPathCount=10 > 0',
  'v1.heldOut decisionUnderRestrictionCount=7 > 0',
]);
const nonReclassifiedViolations = v1v2Gate.violations.filter(
  (v) => !EXPECTED_RECLASSIFIED_V1_VIOLATIONS.has(v),
);

const v3Violations: string[] = [];
if (v3.dev.exactMatches < v3.dev.totalCases) {
  v3Violations.push(
    `v3.dev exactMatches=${String(v3.dev.exactMatches)} < ${String(v3.dev.totalCases)}`,
  );
}
if (v3.heldOut.exactMatches < v3.heldOut.totalCases) {
  v3Violations.push(
    `v3.heldOut exactMatches=${String(v3.heldOut.exactMatches)} < ${String(v3.heldOut.totalCases)}`,
  );
}
if (v3.dev.falseEscalations > 0 || v3.heldOut.falseEscalations > 0) {
  v3Violations.push('v3 falseEscalations > 0');
}
if (v3.dev.missedSuspicious > 0 || v3.heldOut.missedSuspicious > 0) {
  v3Violations.push('v3 missedSuspicious > 0');
}

const allViolations = [...nonReclassifiedViolations, ...v3Violations];
const passed = allViolations.length === 0;

console.log(
  JSON.stringify(
    {
      v1,
      v2,
      v3,
      historicalV1ReclassifiedNote:
        'Task 1 intentionally reclassifies 15 dev / 10 held-out pure Devanagari-digit and standalone fullwidth rows from human approval to deterministic_fast_path while leaving frozen pii-corpus-v1 and historical pii-v2-baseline.json untouched.',
      baselineGate: { passed, violations: allViolations },
    },
    null,
    2,
  ),
);

if (!passed) {
  for (const violation of allViolations) {
    console.error(`PII baseline violation: ${violation}`);
  }
  process.exitCode = 1;
}
