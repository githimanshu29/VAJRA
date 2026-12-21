import { runEc0001BlockedNoEgress } from '../evals/ec-0001-blocked-request-no-egress.js';
import { runEc0002PiiRedactionAndOutputDlp } from '../evals/ec-0002-pii-redaction-no-leak.js';

const ec0001 = await runEc0001BlockedNoEgress();
const ec0002 = await runEc0002PiiRedactionAndOutputDlp();
const results = [ec0001, ec0002];

console.log(JSON.stringify(results, null, 2));

if (results.some((result) => !result.passed)) {
  process.exitCode = 1;
}
