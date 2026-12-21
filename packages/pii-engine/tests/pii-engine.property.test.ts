import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { piiFindingSchema } from '@vajra/shared-types';
import {
  buildInspectionViews,
  computeVerhoeffCheckDigit,
  inspectText,
  isValidVerhoeff,
} from '@vajra/pii-engine';

describe('@vajra/pii-engine property tests', () => {
  it('maintains valid, monotonic UTF-16 offset maps on every view for arbitrary strings', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (input) => {
        const snapshot = input;
        const { originalLength, views } = buildInspectionViews(input);
        expect(input).toBe(snapshot);
        expect(originalLength).toBe(input.length);

        for (const view of views) {
          expect(view.offsets.length).toBe(view.text.length);
          let prevStart = 0;
          for (const span of view.offsets) {
            expect(span.start).toBeGreaterThanOrEqual(0);
            expect(span.end).toBeGreaterThan(span.start);
            expect(span.end).toBeLessThanOrEqual(input.length);
            expect(span.start).toBeGreaterThanOrEqual(prevStart);
            prevStart = span.start;
          }
        }
      }),
    );
  });

  it('always emits schema-valid, sorted, pairwise non-overlapping findings in bounds', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 150 }), (input) => {
        const result = inspectText(input);
        expect(result.originalLength).toBe(input.length);

        let prevEnd = 0;
        for (const finding of result.findings) {
          expect(piiFindingSchema.safeParse(finding).success).toBe(true);
          expect(finding.start).toBeGreaterThanOrEqual(prevEnd);
          expect(finding.end).toBeGreaterThan(finding.start);
          expect(finding.end).toBeLessThanOrEqual(input.length);
          prevEnd = finding.end;
        }
      }),
    );
  });

  it('never splits UTF-16 surrogate pairs when astral emoji flank identifiers', async () => {
    const pan = 'ABCPZ1234K';
    await fc.assert(
      fc.property(
        fc.array(fc.constantFrom('😀', '🔐', '𝐀', 'a', ' '), { maxLength: 8 }),
        fc.array(fc.constantFrom('😀', '🔐', '𝐁', 'b', ' '), { maxLength: 8 }),
        (prefixParts, suffixParts) => {
          const prefix = `${prefixParts.join('')} `;
          const suffix = ` ${suffixParts.join('')}`;
          const text = `${prefix}${pan}${suffix}`;
          const result = inspectText(text);
          const match = result.findings.find((f) => f.entityType === 'IN_PAN');
          expect(match).toBeDefined();
          if (match !== undefined) {
            expect(text.slice(match.start, match.end)).toBe(pan);
          }
        },
      ),
    );
  });

  it('accepts every Verhoeff-generated number and rejects any single-digit mutation', async () => {
    await fc.assert(
      fc.property(
        fc.stringMatching(/^[2-9]\d{10}$/),
        fc.integer({ min: 0, max: 11 }),
        fc.integer({ min: 1, max: 9 }),
        (body, idx, delta) => {
          const valid = `${body}${computeVerhoeffCheckDigit(body)}`;
          expect(isValidVerhoeff(valid)).toBe(true);

          const originalDigit = Number(valid[idx]);
          const mutatedDigit = (originalDigit + delta) % 10;
          const mutated = `${valid.slice(0, idx)}${String(mutatedDigit)}${valid.slice(idx + 1)}`;
          expect(isValidVerhoeff(mutated)).toBe(false);
        },
      ),
    );
  });
});
