import { describe, expect, it, vi } from 'vitest';
import {
  createBufferedCortexTracer,
  createLangSmithCompatibleTracer,
  scrubTracePayload,
} from '@vajra/cortex';

describe('@vajra/cortex PII-scrubbed tracing (Slice 4D)', () => {
  it('recursively scrubs sensitive keys, raw PII, API keys, and approval tokens', () => {
    const rawPan = 'ABCPZ1234K';
    const rawPhone = '+91 9876543210';
    const rawKey = `vajra_${'a'.repeat(16)}_${'B'.repeat(43)}`;
    const fakeJws = 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl';

    const circular: Record<string, unknown> = { ok: true };
    circular['self'] = circular;

    const scrubbed = scrubTracePayload({
      authorization: `Bearer ${rawKey}`,
      approvalToken: fakeJws,
      rawPrompt: `Call ${rawPhone} with PAN ${rawPan}`,
      nested: {
        summary: `Customer PAN ${rawPan}, mobile ${rawPhone}, key ${rawKey}, tok ${fakeJws}`,
        safeCode: 'VAJRA-P2-OBFUSCATION-001',
        privateKey: '-----BEGIN PRIVATE KEY-----abc',
      },
      circular,
    });

    const serialized = JSON.stringify(scrubbed);
    expect(serialized).not.toContain(rawPan);
    expect(serialized).not.toContain('9876543210');
    expect(serialized).not.toContain(rawKey);
    expect(serialized).not.toContain(fakeJws);
    expect(serialized).not.toContain('BEGIN PRIVATE KEY');
    expect(serialized).toContain('VAJRA-P2-OBFUSCATION-001');
    expect(serialized).toContain('[CIRCULAR]');
  });

  it('buffers scrubbed events and sends scrubbed HTTP runs without throwing on transport error', async () => {
    const buffered = createBufferedCortexTracer();
    await buffered.recordRun({
      runName: 'cortex.evaluate',
      threadId: '11111111-1111-4111-8111-111111111111',
      inputs: { prompt: 'PAN ABCPZ1234K' },
      outputs: { finalDecision: 'ALLOW_REDACTED', note: 'Call 9876543210' },
      durationMs: 12.5,
      metadata: { adapterId: 'vajra-cortex-deterministic' },
    });
    const events = buffered.getEvents();
    expect(events).toHaveLength(1);
    expect(JSON.stringify(events)).not.toContain('ABCPZ1234K');
    expect(JSON.stringify(events)).not.toContain('9876543210');

    expect(
      scrubTracePayload({
        inputTokens: 174,
        outputTokens: 'secret',
        tokensUsed: 120,
        approvalToken: 101,
      }),
    ).toEqual({
      inputTokens: 174,
      outputTokens: '[REDACTED]',
      tokensUsed: 120,
      approvalToken: '[REDACTED]',
    });
    let capturedBody = '';
    const fetchMock: typeof fetch = vi.fn((_input, init) => {
      capturedBody = typeof init?.body === 'string' ? init.body : '';
      return Promise.reject(new Error('network_down'));
    });
    const remote = createLangSmithCompatibleTracer({
      endpoint: 'https://langsmith.example.test/runs',
      apiKey: 'lsv2_test_key',
      projectName: 'vajra-test',
      fetchImpl: fetchMock,
    });
    await expect(
      remote.recordRun({
        runName: 'cortex.evaluate',
        threadId: '11111111-1111-4111-8111-111111111111',
        inputs: { summary: 'ABCPZ1234K' },
        outputs: { finalDecision: 'BLOCK' },
        durationMs: 5,
        metadata: {},
      }),
    ).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ redirect: 'error', signal: expect.any(AbortSignal) }),
    );
    expect(capturedBody).not.toContain('ABCPZ1234K');
  });
});
