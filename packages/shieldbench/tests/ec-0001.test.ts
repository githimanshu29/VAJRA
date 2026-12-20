import { describe, expect, it } from 'vitest';
import { runEc0001BlockedNoEgress } from '@vajra/shieldbench';

describe('ShieldBench EC-0001: blocked requests never reach mock provider', () => {
  it('passes every blocked-request no-egress invariant check', async () => {
    const result = await runEc0001BlockedNoEgress();
    expect(result.blockedRequestsReachingProvider).toBe(0);
    expect(result.failedCases).toBe(0);
    expect(result.passed).toBe(true);
    expect(result.totalCases).toBe(7);
  });
});
