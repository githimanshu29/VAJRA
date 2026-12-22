import { describe, expect, it } from 'vitest';
import {
  DEFAULT_CROSS_MESSAGE_MAX_SPAN_MESSAGES,
  DEFAULT_CROSS_MESSAGE_WINDOW_CHARS,
  inspectChatMessages,
  inspectText,
} from '@vajra/pii-engine';
import { redactText } from '@vajra/vault';
import { isActionablePiiFinding } from '@vajra/warden';

describe('Stage B: Indian phone formats, multi-message & cross-role splits, obfuscated PII', () => {
  it('detects dotted, hyphenated, spaced, and parenthesized Indian phone formats with exact offsets', () => {
    const positives = [
      '+91.98765.43210',
      '91.98765.43210',
      '(+91) 98765-43210',
      '(+91).98765.43210',
      '(91) 98765.43210',
      '+91 987 654 3210',
      '+91-98765-43210',
      '098765.43210',
      '98765.43210',
      '987.654.3210',
    ];

    for (const phone of positives) {
      const text = `Reach me at ${phone} urgently.`;
      const res = inspectText(text);
      const match = res.findings.find((f) => f.entityType === 'IN_PHONE');
      expect(match, `expected IN_PHONE for ${phone}`).toBeDefined();
      expect(match?.confidenceTier).toBe('confirmed');
      expect(text.slice(match?.start, match?.end)).toBe(phone);
      const redacted = redactText(text, res.findings.filter(isActionablePiiFinding), 'mask');
      expect(redacted.redactedText).toBe('Reach me at [REDACTED_IN_PHONE] urgently.');
    }

    const negatives = [
      'IP address 192.168.1.10 and version 12.98765.43210 are not mobile numbers.',
      'Release v2.1.43210 and float 98765.43210.12 are metrics.',
      'Short ref 9876.54321 or invalid prefix 58765.43210.',
      'Invoice A18 total 1234.56000 settled.',
    ];
    for (const text of negatives) {
      const res = inspectText(text);
      expect(
        res.findings.filter((f) => f.entityType === 'IN_PHONE'),
        text,
      ).toEqual([]);
    }
  });

  it('reconstructs PII split across 2, 3, and cross-role messages while preserving per-message offsets', () => {
    expect(DEFAULT_CROSS_MESSAGE_WINDOW_CHARS).toBeGreaterThanOrEqual(256);
    expect(DEFAULT_CROSS_MESSAGE_MAX_SPAN_MESSAGES).toBeGreaterThanOrEqual(5);

    // Same-role 3-message PAN split.
    const threeSameRole = [
      { role: 'user' as const, content: 'My PAN is ABC' },
      { role: 'user' as const, content: 'PZ12' },
      { role: 'user' as const, content: '34K please verify' },
    ];
    const r3 = inspectChatMessages(threeSameRole);
    expect(r3[0]?.result.findings.some((f) => f.entityType === 'IN_PAN')).toBe(true);
    expect(r3[1]?.result.findings.some((f) => f.entityType === 'IN_PAN')).toBe(true);
    expect(r3[2]?.result.findings.some((f) => f.entityType === 'IN_PAN')).toBe(true);
    const redacted3 = threeSameRole.map(
      (m, i) =>
        redactText(m.content, (r3[i]?.result.findings ?? []).filter(isActionablePiiFinding), 'mask')
          .redactedText,
    );
    expect(redacted3).toEqual([
      'My PAN is [REDACTED_IN_PAN]',
      '[REDACTED_IN_PAN]',
      '[REDACTED_IN_PAN] please verify',
    ]);
    // Egress re-scan finds zero actionable PII after per-message redaction.
    const rescan3 = inspectChatMessages(
      threeSameRole.map((m, i) => ({ role: m.role, content: redacted3[i] ?? '' })),
    );
    expect(rescan3.flatMap((m) => m.result.findings).filter(isActionablePiiFinding)).toEqual([]);

    // Cross-role 3-message phone split (user -> assistant -> user).
    const crossRole = [
      { role: 'user' as const, content: 'Digits +91.' },
      { role: 'assistant' as const, content: '98765.' },
      { role: 'user' as const, content: '43210 confirmed' },
    ];
    const rCross = inspectChatMessages(crossRole);
    expect(rCross[0]?.result.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);
    expect(rCross[1]?.result.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);
    expect(rCross[2]?.result.findings.some((f) => f.entityType === 'IN_PHONE')).toBe(true);

    // Same cross-role split disabled explicitly respects boundary flag.
    const rNoCross = inspectChatMessages(crossRole, { enableCrossRoleInspection: false });
    expect(rNoCross.flatMap((m) => m.result.findings)).toEqual([]);

    // Separate conversation / unrelated huge prose middle message is NOT bridged.
    const unrelated = [
      { role: 'user' as const, content: 'Code ABCPZ' },
      { role: 'user' as const, content: 'ordinary explanation '.repeat(20) },
      { role: 'user' as const, content: '1234K done' },
    ];
    const rUnrel = inspectChatMessages(unrelated);
    expect(rUnrel.flatMap((m) => m.result.findings)).toEqual([]);

    // Multiple identifiers & Unicode intact across messages.
    const multiUnicode = [
      { role: 'user' as const, content: '😀 PAN ABC' },
      { role: 'user' as const, content: 'PZ1234K and user@example.test' },
    ];
    const rMulti = inspectChatMessages(multiUnicode);
    expect(
      multiUnicode[0]?.content.slice(
        rMulti[0]?.result.findings[0]?.start,
        rMulti[0]?.result.findings[0]?.end,
      ),
    ).toBe('ABC');
    expect(rMulti[1]?.result.findings.some((f) => f.entityType === 'EMAIL')).toBe(true);
  });

  it('detects English digit words, obfuscated emails, reversed PAN, and bounded Base64/Hex without high FPs', () => {
    // 1. English digit words.
    const wordPhone = 'Call nine eight seven six five four three two one zero please';
    const rWord = inspectText(wordPhone);
    const fWord = rWord.findings.find((f) => f.entityType === 'IN_PHONE');
    expect(fWord?.confidenceTier).toBe('probable');
    expect(fWord?.detectorId).toBe('vajra.words.in_phone');
    expect(wordPhone.slice(fWord?.start, fWord?.end)).toBe(
      'nine eight seven six five four three two one zero',
    );
    expect(inspectText('Count one two three four five minutes later').findings).toEqual([]);

    // 2. Obfuscated email.
    const obfEmails = [
      'Mail me at alice at example dot com tomorrow',
      'Contact bob [at] company [dot] co [dot] in now',
      'Send to carol (at) domain (dot) org',
    ];
    for (const s of obfEmails) {
      const r = inspectText(s);
      const f = r.findings.find((x) => x.entityType === 'EMAIL');
      expect(f?.confidenceTier, s).toBe('probable');
      expect(f?.detectorId).toBe('vajra.obfuscated.email');
    }
    expect(inspectText('Meet me at the park dot we leave at five').findings).toEqual([]);

    // 3. Reversed PAN-like: possible without cue, probable with cue.
    const revBare = inspectText('Token K4321ZPCBA observed');
    expect(revBare.findings.find((f) => f.entityType === 'IN_PAN')?.confidenceTier).toBe(
      'possible',
    );
    const revCued = inspectText('Reversed PAN K4321ZPCBA observed');
    expect(revCued.findings.find((f) => f.entityType === 'IN_PAN')?.confidenceTier).toBe(
      'probable',
    );

    // 4. Bounded Base64 & Hex encoded PII.
    const b64Pan = Buffer.from('ABCPZ1234K', 'utf8').toString('base64');
    const rB64 = inspectText(`Encoded ref: ${b64Pan}`);
    expect(rB64.obfuscationDetected).toBe(true);
    expect(rB64.findings.find((f) => f.entityType === 'IN_PAN')?.detectorId).toBe(
      'vajra.encoded.base64',
    );
    const hexPan = Buffer.from('ABCPZ1234K', 'utf8').toString('hex');
    const rHex = inspectText(`Hex payload ${hexPan}`);
    expect(rHex.obfuscationDetected).toBe(true);
    expect(rHex.findings.find((f) => f.entityType === 'IN_PAN')?.detectorId).toBe(
      'vajra.encoded.hex',
    );

    // Non-PII SHA-256 hex digest and inline data URI must NOT false-positive.
    expect(
      inspectText('sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
        .findings,
    ).toEqual([]);
    expect(inspectText(`data:image/png;base64,${b64Pan}`).findings).toEqual([]);
  });

  it('bounds latency on a 64-message conversation with cross-message scanning enabled', () => {
    const msgs = Array.from({ length: 64 }, (_, i) => ({
      role: i % 2 === 0 ? ('user' as const) : ('assistant' as const),
      content: `Ordinary status update #${String(i)} with normal metrics and zero identifiers.`,
    }));
    const start = performance.now();
    const out = inspectChatMessages(msgs);
    const elapsedMs = performance.now() - start;
    expect(out).toHaveLength(64);
    expect(out.flatMap((m) => m.result.findings)).toEqual([]);
    expect(elapsedMs).toBeLessThan(1_000);
  });
});
