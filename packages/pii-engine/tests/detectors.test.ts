import { describe, expect, it } from 'vitest';
import type { PiiEntityType } from '@vajra/shared-types';
import {
  computeGstinCheckDigit,
  computeVerhoeffCheckDigit,
  inspectChatMessages,
  inspectText,
  isValidAadhaarLike,
  isValidGstin,
  isValidPan,
} from '@vajra/pii-engine';

// Synthetically computed test identifiers (never real personal data).
const SYNTH_PAN = 'ABCPZ1234K';
const SYNTH_INVALID_PAN = 'ABCZZ1234K';
const SYNTH_AADHAAR_BODY = '23456789012';
const SYNTH_AADHAAR_DIGITS = `${SYNTH_AADHAAR_BODY}${computeVerhoeffCheckDigit(SYNTH_AADHAAR_BODY)}`;
const SYNTH_AADHAAR_SPACED = `${SYNTH_AADHAAR_DIGITS.slice(0, 4)} ${SYNTH_AADHAAR_DIGITS.slice(4, 8)} ${SYNTH_AADHAAR_DIGITS.slice(8, 12)}`;
const SYNTH_AADHAAR_BAD = `${SYNTH_AADHAAR_BODY}${String((Number(SYNTH_AADHAAR_DIGITS[11]) + 1) % 10)}`;
const SYNTH_GSTIN_PREFIX = `27${SYNTH_PAN}1Z`;
const SYNTH_GSTIN = `${SYNTH_GSTIN_PREFIX}${computeGstinCheckDigit(SYNTH_GSTIN_PREFIX)}`;
const SYNTH_GSTIN_BAD = `${SYNTH_GSTIN_PREFIX}${SYNTH_GSTIN[14] === '0' ? '1' : '0'}`;

describe('@vajra/pii-engine structured Indian PII detectors', () => {
  it('validates Verhoeff, PAN holder code, and GSTIN mod-36 check digits accurately', () => {
    expect(isValidAadhaarLike(SYNTH_AADHAAR_DIGITS)).toBe(true);
    expect(isValidAadhaarLike(SYNTH_AADHAAR_SPACED)).toBe(true);
    expect(isValidAadhaarLike(SYNTH_AADHAAR_BAD)).toBe(false);
    expect(isValidAadhaarLike('012345678901')).toBe(false);

    expect(isValidPan(SYNTH_PAN)).toBe(true);
    expect(isValidPan(SYNTH_INVALID_PAN)).toBe(false);

    expect(isValidGstin(SYNTH_GSTIN)).toBe(true);
    expect(isValidGstin(SYNTH_GSTIN_BAD)).toBe(false);
    expect(isValidGstin(`90${SYNTH_PAN}1Z${computeGstinCheckDigit(`90${SYNTH_PAN}1Z`)}`)).toBe(
      false,
    );
  });

  it('detects all 8 structured categories with exact original offsets and zero raw PII stored', () => {
    const text = [
      `PAN ${SYNTH_PAN}`,
      `AADHAAR ${SYNTH_AADHAAR_SPACED}`,
      `PHONE +91 9876543210`,
      `EMAIL synthetic.user@example.test`,
      `UPI synthetic.user@okaxis`,
      `IFSC SBIN0001234`,
      `khata no: 12345678901234`,
      `GSTIN ${SYNTH_GSTIN}`,
    ].join(' | ');

    const result = inspectText(text);
    const byType = new Map(result.findings.map((f) => [f.entityType, f]));

    expect(byType.get('IN_PAN')?.validationStatus).toBe('valid');
    expect(byType.get('IN_AADHAAR')?.validationStatus).toBe('valid');
    expect(byType.get('IN_AADHAAR')?.sensitivity).toBe('restricted');
    expect(byType.get('IN_PHONE')?.validationStatus).toBe('valid');
    expect(byType.get('EMAIL')?.validationStatus).toBe('valid');
    expect(byType.get('IN_UPI')?.validationStatus).toBe('valid');
    expect(byType.get('IN_IFSC')?.validationStatus).toBe('valid');
    expect(byType.get('IN_BANK_ACCOUNT')?.validationStatus).toBe('unknown');
    expect(byType.get('IN_BANK_ACCOUNT')?.sensitivity).toBe('restricted');
    expect(byType.get('IN_GSTIN')?.validationStatus).toBe('valid');

    // Exact slicing check on every finding (bank account captures digits only, not "khata no:").
    const slice = (entity: PiiEntityType): string => {
      const f = byType.get(entity);
      expect(f, entity).toBeDefined();
      return f !== undefined ? text.slice(f.start, f.end) : '';
    };
    expect(slice('IN_PAN')).toBe(SYNTH_PAN);
    expect(slice('IN_AADHAAR')).toBe(SYNTH_AADHAAR_SPACED);
    expect(slice('IN_PHONE')).toBe('+91 9876543210');
    expect(slice('IN_BANK_ACCOUNT')).toBe('12345678901234');
    expect(slice('IN_GSTIN')).toBe(SYNTH_GSTIN);

    // Privacy invariant: findings metadata must never embed raw matched PII values.
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(SYNTH_PAN);
    expect(serialized).not.toContain(SYNTH_AADHAAR_SPACED);
    expect(serialized).not.toContain('9876543210');
    expect(serialized).not.toContain('synthetic.user@example.test');
    expect(serialized).not.toContain('synthetic.user@okaxis');
    expect(serialized).not.toContain('12345678901234');
    expect(serialized).not.toContain(SYNTH_GSTIN);
  });

  it('avoids valid false positives on corporate emails, 15-digit order IDs, and invoice numbers', () => {
    const clean =
      'Order ID 123456789012345 confirmed. Contact alice@icici.com for invoice 202612219999.';
    const result = inspectText(clean);

    // Only EMAIL is a valid match; 15-digit order ID and icici.com domain produce zero hits.
    expect(
      result.findings.filter((f) => f.validationStatus === 'valid').map((f) => f.entityType),
    ).toEqual(['EMAIL']);
    expect(result.findings.some((f) => f.entityType === 'IN_UPI')).toBe(false);
    expect(result.findings.some((f) => f.entityType === 'IN_BANK_ACCOUNT')).toBe(false);

    // A bare 12-digit invoice number starting with 2 fails Verhoeff and is marked invalid (low confidence).
    const invoiceMatch = result.findings.find((f) => f.entityType === 'IN_AADHAAR');
    if (invoiceMatch !== undefined) {
      expect(clean.slice(invoiceMatch.start, invoiceMatch.end)).toBe('202612219999');
      expect(invoiceMatch.validationStatus).toBe('invalid');
      expect(invoiceMatch.confidence).toBeLessThan(0.5);
    }
  });

  it('flags invalid-checksum PAN/Aadhaar/GSTIN explicitly as validationStatus=invalid', () => {
    const text = `${SYNTH_INVALID_PAN} ${SYNTH_AADHAAR_BAD} ${SYNTH_GSTIN_BAD}`;
    const result = inspectText(text);
    const statuses = new Map(result.findings.map((f) => [f.entityType, f.validationStatus]));

    expect(statuses.get('IN_PAN')).toBe('invalid');
    expect(statuses.get('IN_AADHAAR')).toBe('invalid');
    expect(statuses.get('IN_GSTIN')).toBe('invalid');
  });

  it('prefers IN_GSTIN over its embedded IN_PAN during overlap resolution', () => {
    const result = inspectText(`Tax ID: ${SYNTH_GSTIN}`);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.entityType).toBe('IN_GSTIN');
  });

  it('inspects chat messages without mutating inputs', () => {
    const messages = [
      { role: 'user' as const, content: 'Hello cleanly' },
      { role: 'user' as const, content: `My PAN is ${SYNTH_PAN}` },
    ];
    const snapshot = structuredClone(messages);
    const inspected = inspectChatMessages(messages);

    expect(messages).toEqual(snapshot);
    expect(inspected[0]?.result.findings).toEqual([]);
    expect(inspected[1]?.result.findings[0]?.entityType).toBe('IN_PAN');
  });

  it('detects sentence-final UPI IDs while still rejecting domain extensions like .com or .co.in', () => {
    const sentence =
      'Pay refund to synthpay1@okaxis. Do not treat alice@ybl.com or bob@icici.co.in as UPI.';
    const result = inspectText(sentence);
    const upiFindings = result.findings.filter((f) => f.entityType === 'IN_UPI');
    expect(upiFindings).toHaveLength(1);
    const first = upiFindings[0];
    expect(first !== undefined ? sentence.slice(first.start, first.end) : '').toBe(
      'synthpay1@okaxis',
    );
    expect(
      result.findings
        .filter((f) => f.entityType === 'EMAIL')
        .map((f) => sentence.slice(f.start, f.end)),
    ).toEqual(['alice@ybl.com', 'bob@icici.co.in']);
  });

  it('assigns confirmed/probable/possible confidenceTier alongside numeric confidence', () => {
    // confirmed: format/checksum validated (format validity, NOT identity verification).
    const confirmedRes = inspectText(`PAN ${SYNTH_PAN}, UID ${SYNTH_AADHAAR_DIGITS}`);
    expect(confirmedRes.findings.find((f) => f.entityType === 'IN_PAN')?.confidenceTier).toBe(
      'confirmed',
    );
    expect(confirmedRes.findings.find((f) => f.entityType === 'IN_AADHAAR')?.confidenceTier).toBe(
      'confirmed',
    );

    // probable: contextual banking cue OR explicit ID cue with failing checksum/holder validation.
    const bankRes = inspectText('khata no: 12345678901234');
    expect(bankRes.findings[0]?.confidenceTier).toBe('probable');
    expect(bankRes.findings[0]?.confidence).toBeGreaterThanOrEqual(0.7);

    const cuedBadUid = inspectText(`My Aadhaar is ${SYNTH_AADHAAR_BAD}`);
    const uidFinding = cuedBadUid.findings.find((f) => f.entityType === 'IN_AADHAAR');
    expect(uidFinding?.validationStatus).toBe('invalid');
    expect(uidFinding?.confidenceTier).toBe('probable');
    expect(uidFinding?.confidence).toBeGreaterThanOrEqual(0.6);

    const cuedBadPan = inspectText(`PAN: ${SYNTH_INVALID_PAN}`);
    const panFinding = cuedBadPan.findings.find((f) => f.entityType === 'IN_PAN');
    expect(panFinding?.validationStatus).toBe('invalid');
    expect(panFinding?.confidenceTier).toBe('probable');

    // possible: bare ambiguous format-only match with no context cue and failing checksum.
    const bareBadUid = inspectText('Invoice 202612219999 confirmed.');
    const bareUidFinding = bareBadUid.findings.find((f) => f.entityType === 'IN_AADHAAR');
    expect(bareUidFinding?.validationStatus).toBe('invalid');
    expect(bareUidFinding?.confidenceTier).toBe('possible');
    expect(bareUidFinding?.confidence).toBeLessThan(0.5);

    const bareBadPan = inspectText(`OCR code ${SYNTH_INVALID_PAN}`);
    const barePanFinding = bareBadPan.findings.find((f) => f.entityType === 'IN_PAN');
    expect(barePanFinding?.validationStatus).toBe('invalid');
    expect(barePanFinding?.confidenceTier).toBe('possible');
  });

  it('detects bounded spaced/hyphenated PAN, GSTIN, and IFSC without matching prose hard negatives', () => {
    const spacedPan = `${SYNTH_PAN.slice(0, 5)} ${SYNTH_PAN.slice(5, 9)} ${SYNTH_PAN.slice(9)}`;
    const hyphenPan = `${SYNTH_PAN.slice(0, 5)}-${SYNTH_PAN.slice(5, 9)}-${SYNTH_PAN.slice(9)}`;
    const charSpacedPan = Array.from(SYNTH_PAN).join(' ');
    const spacedGstin = `${SYNTH_GSTIN.slice(0, 2)} ${SYNTH_GSTIN.slice(2, 7)} ${SYNTH_GSTIN.slice(7, 11)} ${SYNTH_GSTIN.slice(11)}`;
    const spacedIfsc = 'SBIN 0 001234';

    for (const token of [spacedPan, hyphenPan, charSpacedPan]) {
      const text = `Check ${token} now.`;
      const res = inspectText(text);
      const hit = res.findings.find((f) => f.entityType === 'IN_PAN');
      expect(hit, token).toBeDefined();
      expect(hit?.validationStatus, token).toBe('valid');
      expect(hit?.confidenceTier, token).toBe('confirmed');
      expect(hit !== undefined ? text.slice(hit.start, hit.end) : '', token).toBe(token);
      expect(res.obfuscationDetected, token).toBe(false);
    }

    const gstText = `GSTIN ${spacedGstin}.`;
    const gstHit = inspectText(gstText).findings.find((f) => f.entityType === 'IN_GSTIN');
    expect(gstHit?.validationStatus).toBe('valid');
    expect(gstHit !== undefined ? gstText.slice(gstHit.start, gstHit.end) : '').toBe(spacedGstin);

    const ifscText = `IFSC ${spacedIfsc}.`;
    const ifscHit = inspectText(ifscText).findings.find((f) => f.entityType === 'IN_IFSC');
    expect(ifscHit?.validationStatus).toBe('valid');
    expect(ifscHit !== undefined ? ifscText.slice(ifscHit.start, ifscHit.end) : '').toBe(
      spacedIfsc,
    );

    // Bounded separator patterns must not falsely match prose hard negatives.
    for (const clean of [
      'Please check order 1234 at desk 5.',
      'Model alpha 2026 x-ray calibration done.',
      'Refer code ABCDE 9999 without suffix.',
      'Batch 12345 67890 cleared QC.',
    ]) {
      expect(inspectText(clean).findings, clean).toEqual([]);
    }
  });

  it('detects identifiers split across adjacent same-role messages and never crosses role boundaries', () => {
    const pan = 'ABCPE1234F';
    const uid = SYNTH_AADHAAR_DIGITS;

    // 1. Space-separated cross-message PAN (user + user) preserves exact partial slices.
    const sameRole = [
      { role: 'user' as const, content: `My PAN is ${pan.slice(0, 5)}` },
      { role: 'user' as const, content: `${pan.slice(5)} please verify.` },
    ];
    const insp1 = inspectChatMessages(sameRole);
    const f0 = insp1[0]?.result.findings[0];
    const f1 = insp1[1]?.result.findings[0];
    expect(f0?.entityType).toBe('IN_PAN');
    expect(f0?.validationStatus).toBe('valid');
    expect(f1?.entityType).toBe('IN_PAN');
    expect(f1?.validationStatus).toBe('valid');
    expect(f0 !== undefined ? sameRole[0]?.content.slice(f0.start, f0.end) : '').toBe('ABCPE');
    expect(f1 !== undefined ? sameRole[1]?.content.slice(f1.start, f1.end) : '').toBe('1234F');

    // 2. Mid-token split (no space) + long prefix (>200 chars) + surrogate pair near boundary.
    const midSplit = [
      { role: 'user' as const, content: `${'x'.repeat(200)} 😀 ${pan.slice(0, 4)}` },
      { role: 'user' as const, content: `${pan.slice(4)} done.` },
    ];
    const inspMid = inspectChatMessages(midSplit);
    const m0 = inspMid[0]?.result.findings[0];
    const m1 = inspMid[1]?.result.findings[0];
    expect(m0 !== undefined ? midSplit[0]?.content.slice(m0.start, m0.end) : '').toBe('ABCP');
    expect(m1 !== undefined ? midSplit[1]?.content.slice(m1.start, m1.end) : '').toBe('E1234F');

    // 3. Cross-message Aadhaar split (user + user) & Phone split.
    const uidSplit = [
      { role: 'user' as const, content: `UID ${uid.slice(0, 4)} ${uid.slice(4, 8)}` },
      { role: 'user' as const, content: `${uid.slice(8)} attached.` },
    ];
    const inspUid = inspectChatMessages(uidSplit);
    expect(inspUid[0]?.result.findings[0]?.entityType).toBe('IN_AADHAAR');
    expect(inspUid[1]?.result.findings[0]?.entityType).toBe('IN_AADHAAR');

    // 4. Default mode detects bounded cross-role splits (user+assistant, system+user)
    // while keeping each message's role & source span independent. Passing
    // `enableCrossRoleInspection: false` strictly disables cross-role joining.
    const crossRoleUA = [
      { role: 'user' as const, content: `My PAN is ${pan.slice(0, 5)}` },
      { role: 'assistant' as const, content: `${pan.slice(5)} is the format.` },
    ];
    const inspUA = inspectChatMessages(crossRoleUA);
    expect(inspUA[0]?.result.findings[0]?.entityType).toBe('IN_PAN');
    expect(inspUA[1]?.result.findings[0]?.entityType).toBe('IN_PAN');
    const inspUANoCross = inspectChatMessages(crossRoleUA, { enableCrossRoleInspection: false });
    expect(inspUANoCross[0]?.result.findings).toEqual([]);
    expect(inspUANoCross[1]?.result.findings).toEqual([]);

    const crossRoleSU = [
      { role: 'system' as const, content: `Prefix ${uid.slice(0, 4)} ${uid.slice(4, 8)}` },
      { role: 'user' as const, content: `${uid.slice(8)} reference.` },
    ];
    const inspSU = inspectChatMessages(crossRoleSU);
    expect(inspSU[0]?.result.findings[0]?.entityType).toBe('IN_AADHAAR');
    expect(inspSU[1]?.result.findings[0]?.entityType).toBe('IN_AADHAAR');
    const inspSUNoCross = inspectChatMessages(crossRoleSU, { enableCrossRoleInspection: false });
    expect(inspSUNoCross[0]?.result.findings).toEqual([]);
    expect(inspSUNoCross[1]?.result.findings).toEqual([]);

    // 5. Obfuscation across boundary propagates to both touched messages.
    const obfSplit = [
      { role: 'user' as const, content: 'My PAN is A\u200BBCPE' },
      { role: 'user' as const, content: '1234F please verify.' },
    ];
    const inspObf = inspectChatMessages(obfSplit);
    expect(inspObf[0]?.result.obfuscationDetected).toBe(true);
    expect(inspObf[1]?.result.obfuscationDetected).toBe(true);
  });
});
