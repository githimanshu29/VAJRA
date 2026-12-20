import { runEc0001BlockedNoEgress } from '../evals/ec-0001-blocked-request-no-egress.js';

const result = await runEc0001BlockedNoEgress();
console.log(JSON.stringify(result, null, 2));

if (!result.passed) {
  process.exitCode = 1;
}
