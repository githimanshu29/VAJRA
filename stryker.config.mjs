/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  packageManager: 'npm',
  testRunner: 'vitest',
  checkers: [],
  vitest: {
    configFile: 'vitest.mutation.config.ts',
  },
  // ignoreStatic: true avoids mutating static constant tables (e.g. Verhoeff D/P/INV lookup tables)
  // while mutating every executable validator, normalizer, overlap, redactor, token, and Cortex branch.
  ignoreStatic: true,
  concurrency: 6,
  timeoutMS: 4_000,
  timeoutFactor: 1.5,
  mutate: [
    'packages/warden/src/lattice.ts',
    'packages/warden/src/deterministic-policy.ts',
    'packages/pii-engine/src/overlap.ts',
    'packages/pii-engine/src/validators.ts',
    'packages/pii-engine/src/normalization.ts',
    'packages/vault/src/redactor.ts',
    'packages/auth/src/approval-token.ts',
    'packages/cortex/src/coordinator.ts',
    'packages/cortex/src/graph.ts',
    'packages/ledger/src/hash-chain.ts',
    'packages/ledger/src/merkle.ts',
    'packages/ledger/src/signing.ts',
    'packages/shared-types/src/provider.ts',
    'apps/worker/src/deletion-saga.ts',
  ],
  reporters: ['progress', 'clear-text', 'json'],
  jsonReporter: {
    fileName: 'reports/mutation/mutation.json',
  },
  coverageAnalysis: 'perTest',
  thresholds: {
    high: 90,
    low: 80,
    break: 75,
  },
  tempDirName: '.stryker-tmp',
};
