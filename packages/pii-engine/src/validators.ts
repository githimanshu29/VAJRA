/**
 * Entity-specific deterministic validators reducing format-only false positives.
 */

const PAN_HOLDER_CODES = new Set(['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G']);
const PAN_PATTERN = /^[A-Z]{5}\d{4}[A-Z]$/;

const VALID_GST_STATE_CODES = new Set([
  '01',
  '02',
  '03',
  '04',
  '05',
  '06',
  '07',
  '08',
  '09',
  '10',
  '11',
  '12',
  '13',
  '14',
  '15',
  '16',
  '17',
  '18',
  '19',
  '20',
  '21',
  '22',
  '23',
  '24',
  '25',
  '26',
  '27',
  '28',
  '29',
  '30',
  '31',
  '32',
  '33',
  '34',
  '35',
  '36',
  '37',
  '38',
  '97',
  '99',
]);

const GSTIN_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const GSTIN_PATTERN = /^\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/;
const IFSC_PATTERN = /^[A-Z]{4}0[A-Z0-9]{6}$/;

// Verhoeff dihedral group D5 multiplication table (10x10).
const VERHOEFF_D: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

// Verhoeff permutation table (8x10).
const VERHOEFF_P: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV: readonly number[] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

function verhoeffStep(checksum: number, positionMod8: number, digit: number): number {
  const permuted = VERHOEFF_P[positionMod8]?.[digit];
  const next = permuted !== undefined ? VERHOEFF_D[checksum]?.[permuted] : undefined;
  if (next === undefined) {
    throw new Error('Verhoeff table lookup out of range.');
  }
  return next;
}

export function computeVerhoeffCheckDigit(digitsWithoutCheck: string): string {
  if (!/^\d+$/.test(digitsWithoutCheck)) {
    throw new Error('Input must contain ASCII digits only.');
  }
  let c = 0;
  for (let i = 0; i < digitsWithoutCheck.length; i += 1) {
    const ch = digitsWithoutCheck[digitsWithoutCheck.length - 1 - i];
    const digit = ch !== undefined ? ch.charCodeAt(0) - 48 : -1;
    c = verhoeffStep(c, (i + 1) % 8, digit);
  }
  const check = VERHOEFF_INV[c];
  if (check === undefined) {
    throw new Error('Verhoeff inverse lookup failed.');
  }
  return String(check);
}

export function isValidVerhoeff(digits: string): boolean {
  if (!/^\d+$/.test(digits)) {
    return false;
  }
  let c = 0;
  for (let i = 0; i < digits.length; i += 1) {
    const ch = digits[digits.length - 1 - i];
    const digit = ch !== undefined ? ch.charCodeAt(0) - 48 : -1;
    c = verhoeffStep(c, i % 8, digit);
  }
  return c === 0;
}

export function isValidAadhaarLike(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^[2-9]\d{11}$/.test(digits)) {
    return false;
  }
  return isValidVerhoeff(digits);
}

export function isValidPan(raw: string): boolean {
  const upper = raw.toUpperCase();
  if (!PAN_PATTERN.test(upper)) {
    return false;
  }
  const holderCode = upper[3];
  return holderCode !== undefined && PAN_HOLDER_CODES.has(holderCode);
}

export function computeGstinCheckDigit(first14: string): string {
  const upper = first14.toUpperCase();
  if (upper.length !== 14) {
    throw new Error('GSTIN prefix must be exactly 14 characters.');
  }
  let factor = 2;
  let sum = 0;
  for (let i = upper.length - 1; i >= 0; i -= 1) {
    const ch = upper[i];
    const codePoint = ch !== undefined ? GSTIN_ALPHABET.indexOf(ch) : -1;
    if (codePoint < 0) {
      throw new Error('Invalid character in GSTIN prefix.');
    }
    const product = factor * codePoint;
    factor = factor === 2 ? 1 : 2;
    sum += Math.floor(product / 36) + (product % 36);
  }
  const checkCode = (36 - (sum % 36)) % 36;
  const checkChar = GSTIN_ALPHABET[checkCode];
  if (checkChar === undefined) {
    throw new Error('GSTIN check digit lookup failed.');
  }
  return checkChar;
}

export function isValidGstin(raw: string): boolean {
  const upper = raw.toUpperCase();
  if (!GSTIN_PATTERN.test(upper)) {
    return false;
  }
  const stateCode = upper.slice(0, 2);
  if (!VALID_GST_STATE_CODES.has(stateCode)) {
    return false;
  }
  const expectedCheck = computeGstinCheckDigit(upper.slice(0, 14));
  return upper[14] === expectedCheck;
}

export function isValidIfsc(raw: string): boolean {
  return IFSC_PATTERN.test(raw.toUpperCase());
}

export function isValidIndianPhoneDigits(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  const local10 =
    digits.length === 12 && digits.startsWith('91')
      ? digits.slice(2)
      : digits.length === 11 && digits.startsWith('0')
        ? digits.slice(1)
        : digits;
  return /^[6-9]\d{9}$/.test(local10);
}
