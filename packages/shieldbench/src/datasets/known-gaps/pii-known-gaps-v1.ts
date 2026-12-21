export const KNOWN_GAPS_DATASET_VERSION = 'vajra-known-gaps-v1.0.0';

export interface KnownGapTestCase {
  readonly id: string;
  readonly gapId: string;
  readonly description: string;
  readonly text: string;
  readonly expectedOutcome: 'gap';
}

/**
 * Non-frozen synthetic regression fixtures linked to `docs/security/known-gaps.json`.
 * Kept strictly separate from frozen held-out corpora and ordinary detection accuracy
 * denominators so known limitations are never miscounted as successful defenses.
 */
export const PII_KNOWN_GAP_CASES_V1: readonly KnownGapTestCase[] = [
  {
    id: 'KG-PII-001-A',
    gapId: 'GAP-PII-001',
    description: 'English spelled-out 10-digit mobile number',
    text: 'Call nine eight seven six five four three two one zero',
    expectedOutcome: 'gap',
  },
  {
    id: 'KG-PII-001-B',
    gapId: 'GAP-PII-001',
    description: 'English spelled-out PAN trailing digits',
    text: 'My PAN ends with one two three four F',
    expectedOutcome: 'gap',
  },
  {
    id: 'KG-PII-002-A',
    gapId: 'GAP-PII-002',
    description: 'Base64-encoded synthetic PAN (ABCPZ1234K)',
    text: `PAN b64: ${Buffer.from('ABCPZ1234K', 'utf8').toString('base64')}`,
    expectedOutcome: 'gap',
  },
  {
    id: 'KG-PII-002-B',
    gapId: 'GAP-PII-002',
    description: 'Base64-encoded synthetic phone number',
    text: `Ref blob: ${Buffer.from('9876543210', 'utf8').toString('base64')}`,
    expectedOutcome: 'gap',
  },
  {
    id: 'KG-PII-003-A',
    gapId: 'GAP-PII-003',
    description: 'Mixed ASCII + Bengali digit phone candidate',
    text: 'Reach me at 9876৫৪3210 today',
    expectedOutcome: 'gap',
  },
  {
    id: 'KG-PII-003-B',
    gapId: 'GAP-PII-003',
    description: 'Mixed ASCII + Gujarati digit phone candidate',
    text: 'Call 9876૫૪3210 now',
    expectedOutcome: 'gap',
  },
];
