import { describe, expect, it } from 'vitest';
import { computeHmacSignature, createInMemoryNonceStore, verifyHmacRequest } from '@vajra/auth';

const SECRET = 'synthetic_hmac_test_secret_32bytes_min';
const NOW_SEC = 1_766_265_600;
const VALID_NONCE = 'nonce_0123456789abcdef';

describe('@vajra/auth optional HMAC-SHA256 request signing', () => {
  it('accepts valid signed request and rejects replay of the same nonce', async () => {
    const nonceStore = createInMemoryNonceStore({ nowMs: () => NOW_SEC * 1000 });
    const rawBody = JSON.stringify({ model: 'synthetic-model-v1' });
    const sig = computeHmacSignature(SECRET, {
      method: 'POST',
      path: '/v1/chat/completions',
      timestampSec: String(NOW_SEC),
      nonce: VALID_NONCE,
      rawBody,
    });

    const first = await verifyHmacRequest({
      scopeKey: 'tenant-a',
      signingSecret: SECRET,
      method: 'POST',
      path: '/v1/chat/completions',
      timestampSec: String(NOW_SEC),
      nonce: VALID_NONCE,
      rawBody,
      providedSignature: `sha256=${sig}`,
      nonceStore,
      nowSec: NOW_SEC,
    });
    expect(first).toEqual({ ok: true });

    const replay = await verifyHmacRequest({
      scopeKey: 'tenant-a',
      signingSecret: SECRET,
      method: 'POST',
      path: '/v1/chat/completions',
      timestampSec: String(NOW_SEC),
      nonce: VALID_NONCE,
      rawBody,
      providedSignature: sig,
      nonceStore,
      nowSec: NOW_SEC,
    });
    expect(replay).toEqual({ ok: false, reason: 'replayed_nonce' });
  });

  it('rejects tampered payloads, stale timestamps, and bad nonces without burning valid nonces', async () => {
    const nonceStore = createInMemoryNonceStore({ nowMs: () => NOW_SEC * 1000 });
    const rawBody = '{"ok":true}';
    const validSig = computeHmacSignature(SECRET, {
      method: 'POST',
      path: '/v1/chat/completions',
      timestampSec: String(NOW_SEC),
      nonce: VALID_NONCE,
      rawBody,
    });

    // Tampered body with valid signature must fail and must NOT consume VALID_NONCE.
    const tampered = await verifyHmacRequest({
      scopeKey: 'tenant-a',
      signingSecret: SECRET,
      method: 'POST',
      path: '/v1/chat/completions',
      timestampSec: String(NOW_SEC),
      nonce: VALID_NONCE,
      rawBody: '{"ok":false}',
      providedSignature: validSig,
      nonceStore,
      nowSec: NOW_SEC,
    });
    expect(tampered).toEqual({ ok: false, reason: 'invalid_signature' });

    // Legitimate request with the same nonce still succeeds!
    const valid = await verifyHmacRequest({
      scopeKey: 'tenant-a',
      signingSecret: SECRET,
      method: 'POST',
      path: '/v1/chat/completions',
      timestampSec: String(NOW_SEC),
      nonce: VALID_NONCE,
      rawBody,
      providedSignature: validSig,
      nonceStore,
      nowSec: NOW_SEC,
    });
    expect(valid).toEqual({ ok: true });

    expect(
      await verifyHmacRequest({
        scopeKey: 'tenant-a',
        signingSecret: SECRET,
        method: 'POST',
        path: '/v1/chat/completions',
        timestampSec: String(NOW_SEC - 301),
        nonce: 'nonce_fresh_0123456789',
        rawBody,
        providedSignature: validSig,
        nonceStore,
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: 'timestamp_out_of_range' });

    expect(
      await verifyHmacRequest({
        scopeKey: 'tenant-a',
        signingSecret: SECRET,
        method: 'POST',
        path: '/v1/chat/completions',
        timestampSec: String(NOW_SEC),
        nonce: 'short',
        rawBody,
        providedSignature: validSig,
        nonceStore,
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: 'invalid_nonce' });
  });

  it('evicts expired nonces and fails closed when maxEntries is reached', () => {
    let clockMs = NOW_SEC * 1000;
    const store = createInMemoryNonceStore({ maxEntries: 1, nowMs: () => clockMs });

    expect(store.claimOnce('scope', 'nonce_first_123456789', 10)).toBe(true);
    expect(store.claimOnce('scope', 'nonce_second_12345678', 10)).toBe(false);

    clockMs += 11_000;
    expect(store.claimOnce('scope', 'nonce_second_12345678', 10)).toBe(true);
  });
});
