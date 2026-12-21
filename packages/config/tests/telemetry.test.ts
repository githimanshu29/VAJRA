import { Writable } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import {
  createLogger,
  createScrubbedSentryReporter,
  createTelemetryRecorder,
  parseTraceparent,
  resolveTraceContext,
  scrubTelemetryAttributes,
} from '@vajra/config';

describe('Phase 6 Telemetry, OTel correlation, Sentry scrubbing, and Pino redaction', () => {
  it('propagates valid W3C traceparent and rejects zero/invalid headers', () => {
    const valid = `00-${'a'.repeat(32)}-${'b'.repeat(16)}-01`;
    const parsed = parseTraceparent(valid);
    expect(parsed?.traceId).toBe('a'.repeat(32));
    expect(parseTraceparent('00-00000000000000000000000000000000-0000000000000000-01')).toBeNull();
    expect(parseTraceparent('invalid-header')).toBeNull();

    const child = resolveTraceContext(valid);
    expect(child.traceId).toBe('a'.repeat(32));
    expect(child.spanId).not.toBe('b'.repeat(16));
    expect(child.traceparent).toMatch(/^00-a{32}-[a-f0-9]{16}-01$/);
  });

  it('scrubs raw PII, API keys, approval tokens, and PEM keys from spans, OTLP export, Sentry, and Pino', async () => {
    const fakeGroqKey = 'gsk_FAKECANARYSECRET123456';
    const fakePan = 'ABCPZ1234K';
    const fakeEmail = 'user@synthetic.test';
    const fakeApproval = 'ed25519.FAKE.TOKEN';

    const scrubbed = scrubTelemetryAttributes({
      authorization: `Bearer ${fakeGroqKey}`,
      approvalToken: fakeApproval,
      note: `Key=${fakeGroqKey} PAN=${fakePan} email=${fakeEmail}`,
      safeRoute: '/v1/chat/completions',
      latencyMs: 12.34,
    });
    const dump = JSON.stringify(scrubbed);
    expect(dump).toContain('/v1/chat/completions');
    expect(dump).not.toContain(fakeGroqKey);
    expect(dump).not.toContain(fakePan);
    expect(dump).not.toContain(fakeEmail);
    expect(dump).not.toContain(fakeApproval);

    const fetchMock = vi.fn<typeof fetch>(() =>
      Promise.resolve(new Response('{}', { status: 200 })),
    );
    const recorder = createTelemetryRecorder({
      serviceName: 'vajra-test',
      otlpEndpoint: 'http://127.0.0.1:4318',
      fetchImpl: fetchMock,
    });
    recorder.recordSpan({
      name: 'POST /v1/chat/completions',
      traceId: 'c'.repeat(32),
      spanId: 'd'.repeat(16),
      durationMs: 10.5,
      status: 'ok',
      attributes: { messages: [{ content: fakePan }], apiKey: fakeGroqKey },
    });
    recorder.recordRequestMetric({
      httpStatus: 200,
      route: 'deterministic_fast_path',
      decision: 'ALLOW_REDACTED',
      redacted: true,
      tokensUsed: 42,
      durationMs: 10.5,
    });
    expect(recorder.formatPrometheusMetrics()).toContain('vajra_requests_total 1');
    expect(recorder.formatPrometheusMetrics()).toContain('vajra_redactions_total 1');
    expect(recorder.formatPrometheusMetrics()).toContain('vajra_tokens_total 42');
    await recorder.flushOtlp?.();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const rawSent = fetchMock.mock.calls[0]?.[1]?.body;
    const sentBody = typeof rawSent === 'string' ? rawSent : '';
    expect(sentBody).not.toContain(fakePan);
    expect(sentBody).not.toContain(fakeGroqKey);

    const sentry = createScrubbedSentryReporter({ dsn: 'https://public@example.invalid/1' });
    const captured = sentry.captureException(new Error(`Boom ${fakePan} ${fakeGroqKey}`), {
      approvalToken: fakeApproval,
    });
    expect(JSON.stringify(captured)).not.toContain(fakePan);
    expect(JSON.stringify(captured)).not.toContain(fakeGroqKey);
    expect(JSON.stringify(captured)).not.toContain(fakeApproval);

    const chunks: string[] = [];
    const logger = createLogger({
      level: 'info',
      destination: new Writable({
        write(chunk: Buffer, _enc, cb) {
          chunks.push(chunk.toString('utf8'));
          cb();
        },
      }),
    });
    logger.info(
      {
        approvalToken: fakeApproval,
        privateKeyPem: 'FAKE_PRIVATE_KEY',
        nonce: 'FAKE_NONCE',
        safe: 'ok',
      },
      'phase6_redact',
    );
    const logOut = chunks.join('');
    expect(logOut).toContain('"safe":"ok"');
    expect(logOut).not.toContain(fakeApproval);
    expect(logOut).not.toContain('FAKE_PRIVATE_KEY');
    expect(logOut).not.toContain('FAKE_NONCE');
  });
});
