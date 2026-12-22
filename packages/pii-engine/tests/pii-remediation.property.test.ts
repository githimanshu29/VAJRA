import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { inspectChatMessages, inspectText } from '@vajra/pii-engine';
import { redactText } from '@vajra/vault';
import { isActionablePiiFinding } from '@vajra/warden';

const FIRST_DIGIT = fc.constantFrom('6', '7', '8', '9');
const DIGITS = (n: number) =>
  fc
    .array(fc.integer({ min: 0, max: 9 }), { minLength: n, maxLength: n })
    .map((a) => a.join(''));
const SEP = fc.constantFrom('.', '-', ' ');
const UPPER = Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZ');

describe('Stage B property-based invariants', () => {
  it('preserves exact UTF-16 offsets and masks dotted/hyphenated/spaced Indian phones', () => {
    void fc.assert(
      fc.property(
        fc.string({ maxLength: 20 }).filter((s) => !/[A-Za-z0-9.]/.test(s)),
        fc.constantFrom('+91', '91', '(+91)', ''),
        FIRST_DIGIT,
        DIGITS(4),
        DIGITS(5),
        SEP,
        (prefix, country, first, left, right, sep) => {
          const phone = `${country}${country ? sep : ''}${first}${left}${sep}${right}`;
          const text = `Prefix ${prefix} ${phone} suffix`;
          const res = inspectText(text);
          const hit = res.findings.find((f) => f.entityType === 'IN_PHONE');
          expect(hit).toBeDefined();
          if (hit === undefined) return;
          expect(hit.start).toBeGreaterThanOrEqual(0);
          expect(hit.end).toBeLessThanOrEqual(text.length);
          expect(text.slice(hit.start, hit.end)).toBe(phone);
          const redacted = redactText(text, res.findings.filter(isActionablePiiFinding), 'mask');
          expect(redacted.redactedText).not.toContain(phone);
        },
      ),
      { numRuns: 50 },
    );
  });

  it('redacts every 3-message PAN split across arbitrary role sequences so rescan stays clean', () => {
    const panArb = fc
      .tuple(
        fc.array(fc.constantFrom(...UPPER), { minLength: 3, maxLength: 3 }),
        fc.constantFrom('P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G'),
        fc.constantFrom(...UPPER),
        DIGITS(4),
        fc.constantFrom(...UPPER),
      )
      .map(([a, h, c, d, last]) => `${a.join('')}${h}${c}${d}${last}`);
    const roleArb = fc.constantFrom<'user' | 'assistant'>('user', 'assistant');

    void fc.assert(
      fc.property(
        panArb,
        fc.integer({ min: 1, max: 4 }),
        fc.integer({ min: 5, max: 9 }),
        fc.tuple(roleArb, roleArb, roleArb),
        (pan, s1, s2, roles) => {
          const messages = [
            { role: roles[0], content: `ref ${pan.slice(0, s1)}` },
            { role: roles[1], content: pan.slice(s1, s2) },
            { role: roles[2], content: `${pan.slice(s2)} end` },
          ];
          const res = inspectChatMessages(messages);
          const redacted = messages.map((m, i) => ({
            role: m.role,
            content: redactText(
              m.content,
              (res[i]?.result.findings ?? []).filter(isActionablePiiFinding),
              'mask',
            ).redactedText,
          }));
          const rescan = inspectChatMessages(redacted);
          expect(rescan.flatMap((m) => m.result.findings).filter(isActionablePiiFinding)).toEqual(
            [],
          );
        },
      ),
      { numRuns: 40 },
    );
  });
});
