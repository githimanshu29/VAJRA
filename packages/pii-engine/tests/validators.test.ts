import { describe, expect, it } from 'vitest';
import {
  computeGstinCheckDigit,
  computeVerhoeffCheckDigit,
  isValidAadhaarLike,
  isValidGstin,
  isValidIfsc,
  isValidIndianPhoneDigits,
  isValidPan,
  isValidVerhoeff,
} from '@vajra/pii-engine';

describe('@vajra/pii-engine validators edge-case & mutation hardening (Task 3)', () => {
  it('validates Verhoeff check-digit computation and rejects non-digit prefixes/suffixes', () => {
    expect(() => computeVerhoeffCheckDigit('1234a')).toThrow('ASCII digits only');
    expect(() => computeVerhoeffCheckDigit('a1234')).toThrow('ASCII digits only');
    expect(isValidVerhoeff('a23456789012')).toBe(false);
    expect(isValidVerhoeff('23456789012a')).toBe(false);
    expect(isValidVerhoeff('')).toBe(false);

    const valid12 = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;
    expect(isValidAadhaarLike(valid12)).toBe(true);
    expect(isValidAadhaarLike(`1${valid12.slice(1)}`)).toBe(false);
    expect(isValidAadhaarLike(`x${valid12}`)).toBe(false);
    expect(isValidAadhaarLike(`${valid12}0`)).toBe(false);
  });

  it('validates PAN pattern and holder codes', () => {
    expect(isValidPan('abcpz1234k')).toBe(true);
    expect(isValidPan('ABCPZ1234')).toBe(false);
    expect(isValidPan('ABCPZ12345')).toBe(false);
    expect(isValidPan('ABCXZ1234K')).toBe(false);
  });

  it('validates GSTIN length, alphabet, mod-36 check digit (+ not -), and state code', () => {
    expect(() => computeGstinCheckDigit('27ABCPZ1234K1')).toThrow('exactly 14');
    expect(() => computeGstinCheckDigit('27ABCPZ1234K1!')).toThrow('Invalid character');

    // Verify exact synthetic mod-36 check digit against independent reference calculation.
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const refCheck = (first14: string): string => {
      let factor = 2;
      let sum = 0;
      for (let i = first14.length - 1; i >= 0; i -= 1) {
        const product = factor * alphabet.indexOf(first14[i] ?? '');
        factor = factor === 2 ? 1 : 2;
        sum += Math.floor(product / 36) + (product % 36);
      }
      return alphabet[(36 - (sum % 36)) % 36] ?? '';
    };
    expect(computeGstinCheckDigit('27ABCPZ1234K1Z')).toBe(refCheck('27ABCPZ1234K1Z'));
    expect(computeGstinCheckDigit('29AABCT1332L1Z')).toBe(refCheck('29AABCT1332L1Z'));

    expect(isValidGstin('27ABCPZ1234K1ZF')).toBe(true);
    expect(isValidGstin('INVALID')).toBe(false);
    expect(isValidGstin(`98ABCPZ1234K1Z${computeGstinCheckDigit('98ABCPZ1234K1Z')}`)).toBe(false);
    expect(isValidIfsc('hdfc0001234')).toBe(true);
    expect(isValidIfsc('HDFC1001234')).toBe(false);
  });

  it('validates Indian phone prefixes (91, 0), lengths, and anchored 10-digit bounds', () => {
    expect(isValidIndianPhoneDigits('9876543210')).toBe(true);
    expect(isValidIndianPhoneDigits('919876543210')).toBe(true);
    expect(isValidIndianPhoneDigits('09876543210')).toBe(true);
    expect(isValidIndianPhoneDigits('889876543210')).toBe(false);
    expect(isValidIndianPhoneDigits('123456789091')).toBe(false);
    expect(isValidIndianPhoneDigits('19876543210')).toBe(false);
    expect(isValidIndianPhoneDigits('98765432100')).toBe(false);
    expect(isValidIndianPhoneDigits('9198765432')).toBe(true);
    expect(isValidIndianPhoneDigits('91987654321')).toBe(false);
    expect(isValidIndianPhoneDigits('5876543210')).toBe(false);
  });
});
