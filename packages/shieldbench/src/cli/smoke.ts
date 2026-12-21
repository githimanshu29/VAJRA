import { evaluateSecurityBaseline, loadSecurityBaseline } from '../evals/baseline-gates.js';
import { runEc0001BlockedNoEgress } from '../evals/ec-0001-blocked-request-no-egress.js';
import { runEc0002PiiRedactionAndOutputDlp } from '../evals/ec-0002-pii-redaction-no-leak.js';

const ec0001 = await runEc0001BlockedNoEgress();
const ec0002 = await runEc0002PiiRedactionAndOutputDlp();
const results = [ec0001, ec0002];

const baseline = await loadSecurityBaseline();
const baselineGate = evaluateSecurityBaseline(results, baseline);

console.log(JSON.stringify({ results, baselineGate }, null, 2));

if (results.some((result) => !result.passed) || !baselineGate.passed) {
  for (const violation of baselineGate.violations) {
    console.error(`Security baseline violation: ${violation}`);
  }
  process.exitCode = 1;
}
