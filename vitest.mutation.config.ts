import path from 'node:path';
import { defineConfig } from 'vitest/config';

const rootDir = import.meta.dirname;

export default defineConfig({
  resolve: {
    alias: {
      '@vajra/shared-types': path.resolve(rootDir, 'packages/shared-types/src/index.ts'),
      '@vajra/config': path.resolve(rootDir, 'packages/config/src/index.ts'),
      '@vajra/database': path.resolve(rootDir, 'packages/database/src/index.ts'),
      '@vajra/auth': path.resolve(rootDir, 'packages/auth/src/index.ts'),
      '@vajra/pii-engine': path.resolve(rootDir, 'packages/pii-engine/src/index.ts'),
      '@vajra/vault': path.resolve(rootDir, 'packages/vault/src/index.ts'),
      '@vajra/warden': path.resolve(rootDir, 'packages/warden/src/index.ts'),
      '@vajra/lexicon': path.resolve(rootDir, 'packages/lexicon/src/index.ts'),
      '@vajra/cortex': path.resolve(rootDir, 'packages/cortex/src/index.ts'),
      '@vajra/ledger': path.resolve(rootDir, 'packages/ledger/src/index.ts'),
      '@vajra/worker': path.resolve(rootDir, 'apps/worker/src/index.ts'),
      '@vajra/testkit': path.resolve(rootDir, 'packages/testkit/src/index.ts'),
      '@vajra/api': path.resolve(rootDir, 'apps/api/src/index.ts'),
      '@vajra/shieldbench': path.resolve(rootDir, 'packages/shieldbench/src/index.ts'),
    },
  },
  test: {
    environment: 'node',
    env: {
      VAJRA_ENV: 'test',
      NODE_ENV: 'test',
    },
    clearMocks: true,
    testTimeout: 15_000,
    include: [
      'packages/warden/tests/**/*.test.ts',
      'packages/pii-engine/tests/**/*.test.ts',
      'packages/vault/tests/**/*.test.ts',
      'packages/auth/tests/approval-token.test.ts',
      'packages/cortex/tests/**/*.test.ts',
      'packages/ledger/tests/**/*.test.ts',
      'packages/shared-types/tests/**/*.test.ts',
      'apps/worker/tests/**/*.test.ts',
      'packages/shieldbench/tests/ec-0002.test.ts',
    ],
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      '**/*.integration.test.ts',
      // Spawns compiled dist/inspection-worker.js (not Stryker-instrumented src/).
      'packages/pii-engine/tests/perf-and-pool.test.ts',
    ],
  },
});
