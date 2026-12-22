import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { ConfigValidationError, createLogger, loadEnv } from '@vajra/config';

describe('@vajra/config', () => {
  it('loads valid defaults when optional environment vars are omitted', () => {
    const env = loadEnv({});
    expect(env.NODE_ENV).toBe('development');
    expect(env.PORT).toBe(3000);
    expect(env.HOST).toBe('127.0.0.1');
    expect(env.LOG_LEVEL).toBe('info');
    expect(env.REQUEST_BODY_LIMIT).toBe('100kb');
    expect(env.TRUST_PROXY).toBe(false);
  });

  it('parses TRUST_PROXY explicitly and rejects invalid values', () => {
    expect(loadEnv({ TRUST_PROXY: 'true' }).TRUST_PROXY).toBe(true);
    expect(loadEnv({ TRUST_PROXY: '1' }).TRUST_PROXY).toBe(1);
    expect(loadEnv({ TRUST_PROXY: 'false' }).TRUST_PROXY).toBe(false);
    expect(() => loadEnv({ TRUST_PROXY: 'invalid' })).toThrow(ConfigValidationError);
  });

  it('fails fast on invalid env values without echoing secret values', () => {
    const fakeSecret = 'INVALID_PORT_CANARY_VALUE';
    let caught: unknown;
    try {
      loadEnv({ PORT: fakeSecret, LOG_LEVEL: 'verbose' });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ConfigValidationError);
    if (caught instanceof ConfigValidationError) {
      expect(caught.invalidKeys).toEqual(expect.arrayContaining(['PORT', 'LOG_LEVEL']));
      expect(caught.message).not.toContain(fakeSecret);
    }
  });

  it('redacts sensitive fields in Pino structured logs', () => {
    const chunks: string[] = [];
    const stream = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        chunks.push(chunk.toString('utf8'));
        callback();
      },
    });

    const logger = createLogger({ level: 'info', service: 'config-test', destination: stream });
    logger.info(
      {
        authorization: 'Bearer fake-secret-token',
        'x-api-key': 'fake-api-key-123',
        APPROVAL_PRIVATE_KEY_PEM: 'FAKE_PEM_CANARY',
        messages: [{ role: 'user', content: 'SYNTHETIC_SECRET_PROMPT' }],
        prompt: 'SYNTHETIC_SECRET_PROMPT',
        rawPii: 'FAKE_IDENTIFIER_VALUE',
        safeField: 'visible-value',
      },
      'redaction_test',
    );

    const output = chunks.join('');
    expect(output).toContain('visible-value');
    expect(output).toContain('[REDACTED]');
    expect(output).not.toContain('fake-secret-token');
    expect(output).not.toContain('fake-api-key-123');
    expect(output).not.toContain('FAKE_PEM_CANARY');
    expect(output).not.toContain('SYNTHETIC_SECRET_PROMPT');
    expect(output).not.toContain('FAKE_IDENTIFIER_VALUE');
  });

  it('parses optional Ed25519 approval key env vars', () => {
    const env = loadEnv({
      APPROVAL_SIGNING_KEY_ID: 'k1',
      APPROVAL_PRIVATE_KEY_PEM: 'placeholder-pem',
      APPROVAL_PUBLIC_KEYS_JSON: '{"k1":"placeholder-pub"}',
    });
    expect(env.APPROVAL_SIGNING_KEY_ID).toBe('k1');
    expect(env.APPROVAL_PRIVATE_KEY_PEM).toBe('placeholder-pem');
    expect(env.APPROVAL_PUBLIC_KEYS_JSON).toBe('{"k1":"placeholder-pub"}');
  });

  it('parses optional worker env vars with safe defaults', () => {
    const defaults = loadEnv({});
    expect(defaults.WORKER_DATABASE_URL).toBeUndefined();
    expect(defaults.WORKER_TENANT_IDS).toBeUndefined();
    expect(defaults.WORKER_OUTBOX_POLL_INTERVAL_MS).toBe(2_000);

    const custom = loadEnv({
      WORKER_DATABASE_URL: 'postgresql://worker_runtime:placeholder@localhost:5432/vajra',
      WORKER_TENANT_IDS: 'e58e6236-5ce8-41d0-b220-c7ade49985c8',
      WORKER_OUTBOX_POLL_INTERVAL_MS: '500',
    });
    expect(custom.WORKER_DATABASE_URL).toContain('worker_runtime');
    expect(custom.WORKER_TENANT_IDS).toBe('e58e6236-5ce8-41d0-b220-c7ade49985c8');
    expect(custom.WORKER_OUTBOX_POLL_INTERVAL_MS).toBe(500);
  });
});
