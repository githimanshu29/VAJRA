import { spawnSync } from 'node:child_process';

// Cross-platform launcher for offline test/smoke CLIs.
// Sets VAJRA_ENV/NODE_ENV to "test" ONLY when unset so an explicit
// VAJRA_ENV=production or NODE_ENV=staging continues to fail closed.
const [scriptPath, ...rest] = process.argv.slice(2);
if (!scriptPath) {
  console.error('Usage: node scripts/run-test-cli.mjs <ts-script> [...args]');
  process.exit(1);
}

const env = { ...process.env };
if (env.VAJRA_ENV === undefined) {
  env.VAJRA_ENV = 'test';
}
if (env.NODE_ENV === undefined) {
  env.NODE_ENV = 'test';
}

const result = spawnSync(process.execPath, ['--import', 'tsx', scriptPath, ...rest], {
  stdio: 'inherit',
  env,
  shell: false,
});

process.exit(result.status ?? 1);
