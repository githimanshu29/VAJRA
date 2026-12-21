import { describe, expect, it } from 'vitest';
import { runEc0006CortexAblation } from '@vajra/shieldbench';

describe('ShieldBench EC-0006: Cortex monotonic authority, tracing scrub & ablation', () => {
  it('verifies zero relaxations, zero trace leaks, 100% fail-closed faults, and publishes paired ablation metrics', async () => {
    const report = await runEc0006CortexAblation();
    expect(report.evalCardId).toBe('EC-0006');
    expect(report.passed).toBe(true);
    expect(report.observedRelaxationCount).toBe(0);
    expect(report.tracePiiLeakCount).toBe(0);
    expect(report.invalidOutputFailClosedCount).toBe(report.invalidOutputTrialCount);
    expect(report.forgedCitationFailClosedCount).toBe(report.forgedCitationTrialCount);
    expect(report.budgetFaultEscalatedCount).toBe(report.budgetFaultTrialCount);
    expect(report.pairedCaseCount).toBeGreaterThanOrEqual(16);
    expect(report.cortexTightenedWithoutConsentCount).toBeGreaterThanOrEqual(1);
  });
});
