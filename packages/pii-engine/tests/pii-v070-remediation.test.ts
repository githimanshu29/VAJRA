import { describe, expect, it } from 'vitest';
import { computeVerhoeffCheckDigit, inspectText, PII_ENGINE_VERSION } from '@vajra/pii-engine';
import { redactText } from '@vajra/vault';
import { evaluateDeterministicPolicy, isActionablePiiFinding } from '@vajra/warden';

describe('@vajra/pii-engine v0.7.0 remediation regressions', () => {
  it('detects grouped/dashed PAN, odd phone groupings, 4-8 Aadhaar spacing, bank cue "is", and escalates combined ZW+Cyrillic+grouped evasion', () => {
    expect(PII_ENGINE_VERSION).toBe('0.7.1');

    // Grouped and dashed PAN
    for (const raw of ['AB CPE 1234 F', 'ABC-PE-1234-F', 'AB-CP-E1234-F', 'A B C P E 1 2 3 4 F']) {
      const text = `My PAN is ${raw} please.`;
      const res = inspectText(text);
      const hit = res.findings.find((f) => f.entityType === 'IN_PAN');
      expect(hit, raw).toBeDefined();
      expect(hit?.confidenceTier).toBe('confirmed');
      expect(text.slice(hit?.start, hit?.end)).toBe(raw);
    }

    // Odd Indian phone groupings
    for (const raw of ['98 765 432 10', '987 65 432 10', '98 76 54 32 10', '+91.98765.43210']) {
      const text = `Call ${raw} now.`;
      const res = inspectText(text);
      const hit = res.findings.find((f) => f.entityType === 'IN_PHONE');
      expect(hit, raw).toBeDefined();
      expect(hit?.confidenceTier).toBe('confirmed');
      expect(text.slice(hit?.start, hit?.end)).toBe(raw);
    }

    // Combined ZW + Cyrillic homoglyph + grouped spacing must escalate & redact
    const combined = 'PAN is \u0410B\u200B CPE 1234 F check';
    const rComb = inspectText(combined);
    expect(rComb.obfuscationDetected).toBe(true);
    expect(rComb.findings.some((f) => f.entityType === 'IN_PAN')).toBe(true);
    const dComb = evaluateDeterministicPolicy(
      { model: 't', messages: [{ role: 'user', content: combined }] },
      [rComb],
    );
    expect(dComb.decision).toBe('REQUIRE_HUMAN_APPROVAL');

    // 4-8 Aadhaar spacing after ZW strip
    const validUid = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;
    const uidZw = `Aadhaar ${validUid.slice(0, 4)} ${validUid.slice(4, 8)}\u200B${validUid.slice(8)}`;
    const rUid = inspectText(uidZw);
    expect(rUid.obfuscationDetected).toBe(true);
    expect(rUid.findings.some((f) => f.entityType === 'IN_AADHAAR')).toBe(true);
    const dUid = evaluateDeterministicPolicy(
      { model: 't', messages: [{ role: 'user', content: uidZw }] },
      [rUid],
    );
    expect(dUid.decision).toBe('BLOCK');

    // Bank account with linking verb "is" / "(" / "->"
    for (const s of [
      'Intake ticket: account number is 4012123456789.',
      'Customer wrote regarding account number (4012123456789).',
      'Billing check uses account number -> 4012123456789.',
    ]) {
      expect(
        inspectText(s).findings.some((f) => f.entityType === 'IN_BANK_ACCOUNT'),
        s,
      ).toBe(true);
    }
  });

  it('detects Hinglish spelling variants, cued spaced/dashed reversed PAN, hex-encoded phones, and avoids RFC-4122 UUID Aadhaar FPs', () => {
    // Hinglish variants
    const variant = 'Mera number nau aath saat chey paanch chaar teen do ek shoonya hai';
    const rVar = inspectText(variant);
    const hitVar = rVar.findings.find((f) => f.entityType === 'IN_PHONE');
    expect(hitVar?.confidenceTier).toBe('probable');
    const redVar = redactText(variant, rVar.findings.filter(isActionablePiiFinding), 'mask');
    expect(redVar.redactedText).toBe('Mera number [REDACTED_IN_PHONE] hai');

    const variant2 = 'Phone saat paach chey shoonya ek do teen aath nau chey';
    expect(inspectText(variant2).findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);

    // Cued spaced/dashed reversed PAN
    for (const s of [
      'Reversed PAN F 4321 EPCBA please check',
      'Backwards PAN: F4321-EPCBA please check',
    ]) {
      const r = inspectText(s);
      const hit = r.findings.find((f) => f.entityType === 'IN_PAN');
      expect(hit?.confidenceTier, s).toBe('probable');
    }

    // Hex-encoded phone (all-decimal hex chars 0x30..0x39!)
    const hexPhone = Buffer.from('9876543210', 'utf8').toString('hex');
    const rHex = inspectText(`Hex payload ${hexPhone} attached.`);
    expect(rHex.obfuscationDetected).toBe(true);
    expect(rHex.findings.find((f) => f.entityType === 'IN_PHONE')?.detectorId).toBe(
      'vajra.encoded.hex',
    );

    // RFC-4122 UUID whose trailing 12 digits happen to pass Verhoeff must NOT falsely BLOCK.
    const uuid = 'Trace 123e4567-e89b-12d3-a456-426614174000 closed.';
    const rUuid = inspectText(uuid);
    expect(rUuid.findings).toEqual([]);
    const dUuid = evaluateDeterministicPolicy(
      { model: 't', messages: [{ role: 'user', content: uuid }] },
      [rUuid],
    );
    expect(dUuid.decision).toBe('ALLOW_UNMODIFIED');

    // Technical negatives remain clean
    expect(inspectText('Label alpha 2026 x-ray in calibration log.').findings).toEqual([]);
    expect(inspectText('Gateway bound to 192.168.10.25 internally.').findings).toEqual([]);
    expect(inspectText('Upgrade runtime from 12.34.56.7890 to latest.').findings).toEqual([]);
    expect(inspectText('Order reference ORD-9876543210123 shipped.').findings).toEqual([]);
  });
});

it.each(['F 4321 EP CBA', 'F4321-EPCBA'])(
  'masks just the reversed PAN after alphabetic cues (%s)',
  (raw) => {
    const text = 'Reversed PAN ' + raw + ' please check.';
    const hits = inspectText(text).findings.filter(isActionablePiiFinding);
    expect(redactText(text, hits, 'mask').redactedText).toBe(
      'Reversed PAN [REDACTED_IN_PAN] please check.',
    );
  },
);
