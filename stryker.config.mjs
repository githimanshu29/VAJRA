/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  packageManager: 'npm',
  testRunner: 'vitest',
  checkers: [],
  vitest: {
    configFile: 'vitest.mutation.config.ts',
  },
  ignoreStatic: true,
  concurrency: 4,
  timeoutMS: 4_000,
  timeoutFactor: 1.5,
  mutate: [
    'packages/warden/src/lattice.ts',
    'packages/warden/src/deterministic-policy.ts',
    'packages/pii-engine/src/overlap.ts',
    'packages/vault/src/redactor.ts',
    // Note: packages/pii-engine/src/validators.ts is excluded from default npm run test:mutation
    // because 170 static Verhoeff table mutants account for ~92% of runtime and loop-bound
    // mutations trigger repeated timeouts; deterministic + fast-check single-digit mutation
    // tests cover Verhoeff, PAN, GSTIN, IFSC, and phone validation directly.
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
