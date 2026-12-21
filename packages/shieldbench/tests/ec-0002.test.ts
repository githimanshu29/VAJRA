import { describe, expect, it } from 'vitest';
import { runEc0002PiiRedactionAndOutputDlp } from '@vajra/shieldbench';

describe('ShieldBench EC-0002: PII redaction, obfuscation escalation, and output DLP', () => {
  it('passes all 6 EC-0002 invariant checks', async () => {
    const result = await runEc0002PiiRedactionAndOutputDlp();
    expect(result.blockedRequestsReachingProvider).toBe(0);
    expect(result.failedCases).toBe(0);
    expect(result.passed).toBe(true);
    expect(result.totalCases).toBe(6);
  });
});
