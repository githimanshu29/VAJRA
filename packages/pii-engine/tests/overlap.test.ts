import { describe, expect, it } from 'vitest';
import { resolveOverlaps } from '@vajra/pii-engine';
import type { PiiFinding } from '@vajra/shared-types';

function finding(overrides: Partial<PiiFinding> = {}): PiiFinding {
  return {
    entityType: 'IN_PAN',
    start: 0,
    end: 10,
    confidence: 0.9,
    confidenceTier: 'confirmed',
    detectorId: 'test',
    detectorVersion: '0.2.0',
    validationStatus: 'valid',
    sensitivity: 'high',
    viewId: 'raw',
    ...overrides,
  };
}

describe('@vajra/pii-engine resolveOverlaps', () => {
  it('breaks overlap ties by validationStatus, sensitivity, entityType, length, confidence, and view cleanliness', () => {
    // 1. validationStatus: valid beats unknown beats invalid
    expect(
      resolveOverlaps([
        finding({
          entityType: 'IN_AADHAAR',
          validationStatus: 'invalid',
          sensitivity: 'restricted',
        }),
        finding({ entityType: 'IN_PHONE', validationStatus: 'valid', sensitivity: 'high' }),
      ])[0]?.entityType,
    ).toBe('IN_PHONE');

    // 2. sensitivity: restricted beats high when validationStatus ties
    expect(
      resolveOverlaps([
        finding({ entityType: 'IN_GSTIN', sensitivity: 'high' }),
        finding({ entityType: 'IN_PHONE', sensitivity: 'restricted' }),
      ])[0]?.entityType,
    ).toBe('IN_PHONE');

    // 3. entity precedence: IN_GSTIN beats IN_PAN when validation and sensitivity tie
    expect(
      resolveOverlaps([
        finding({ entityType: 'IN_PAN', end: 15 }),
        finding({ entityType: 'IN_GSTIN', end: 15 }),
      ])[0]?.entityType,
    ).toBe('IN_GSTIN');

    // 4. longer span beats shorter span when entity ties
    const longer = resolveOverlaps([finding({ end: 8 }), finding({ end: 12 })]);
    expect(longer).toHaveLength(1);
    expect(longer[0]?.end).toBe(12);

    // 5. higher confidence beats lower confidence when length ties
    const higherConf = resolveOverlaps([
      finding({ confidence: 0.7, viewId: 'raw' }),
      finding({ confidence: 0.95, viewId: 'confusable_folded' }),
    ]);
    expect(higherConf[0]?.confidence).toBe(0.95);

    // 6. cleaner view beats obfuscated view when confidence ties
    const cleanerView = resolveOverlaps([
      finding({ viewId: 'confusable_folded' }),
      finding({ viewId: 'raw' }),
    ]);
    expect(cleanerView[0]?.viewId).toBe('raw');
  });

  it('keeps touching spans (start === prev.end), sorts by start then end, and breaks exact ties deterministically', () => {
    const touching = resolveOverlaps([
      finding({ start: 5, end: 10, entityType: 'IN_PHONE' }),
      finding({ start: 0, end: 5, entityType: 'IN_PAN' }),
    ]);
    expect(touching.map((f) => [f.start, f.end])).toEqual([
      [0, 5],
      [5, 10],
    ]);

    // Earlier start wins when overlapping spans tie on rank, length, confidence, and view.
    const sameSpanTie = resolveOverlaps([
      finding({ start: 2, end: 6 }),
      finding({ start: 0, end: 4 }),
    ]);
    expect(sameSpanTie).toHaveLength(1);
    expect(sameSpanTie[0]?.start).toBe(0);

    // Identical spans are deduplicated to one winner.
    const duplicate = resolveOverlaps([
      finding({ start: 0, end: 4 }),
      finding({ start: 0, end: 4 }),
    ]);
    expect(duplicate).toHaveLength(1);
  });
});
