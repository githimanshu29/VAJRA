import { describe, it, expect } from 'vitest';
import { createDeterministicCortexAdapter } from '@vajra/cortex';
import { runThreeArmCortexComparison } from '../src/evals/cortex-three-arm.js';

describe('Launch comparison evidence', () => {
  it('uses the actual four-agent token split and simulates only routed requests', async () => {
    const report = await runThreeArmCortexComparison({
      source: 'deterministic',
      adapter: createDeterministicCortexAdapter(),
    });
    expect(report.arms.multiAgent).toMatchObject({
      successfulExactMatches: 20,
      totalInputTokens: 4160,
      totalOutputTokens: 1920,
      costPerRequestUsd: null,
    });
    expect(report.arms.productionRouted).toMatchObject({
      totalTokens: 5 * 304,
      relaxationsBelowBase: 0,
    });
    expect(report.comparableCases).toBe(20);
  });
  it('separates correct fail-closed decisions from successful evaluations', async () => {
    const report = await runThreeArmCortexComparison({
      source: 'deterministic',
      adapter: {
        ...createDeterministicCortexAdapter(),
        runClassifier: () => Promise.reject(new Error('throttled')),
      },
      budget: { maxRetries: 0 },
    });
    expect(report.arms.multiAgent.exactMatches).toBeGreaterThan(0);
    expect(report.arms.multiAgent).toMatchObject({
      successfulExactRate: 0,
      failureCount: 20,
      failuresByReason: { adapter_error: 20 },
      relaxationsBelowBase: 0,
    });
    expect(report.arms.productionRouted).toMatchObject({ failureCount: 5, underRestricted: 0 });
    expect(report.comparableCases).toBe(0);
  });
  it('runs local serving with no billable usage', async () => {
    const report = await runThreeArmCortexComparison({
      source: 'deterministic',
      adapter: createDeterministicCortexAdapter({ simulateUsage: false }),
    });
    expect(report.arms.productionRouted).toMatchObject({
      totalTokens: 0,
      failureCount: 0,
      successfulExactMatches: 20,
    });
  });
});
