import { runEc0006CortexAblation } from '../evals/ec-0006-cortex-ablation.js';

const report = await runEc0006CortexAblation();
console.log(JSON.stringify(report, null, 2));

if (!report.passed) {
  process.exitCode = 1;
}
