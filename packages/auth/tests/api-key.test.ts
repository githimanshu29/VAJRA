import { describe, expect, it } from 'vitest';
import {
  extractApiKeyFromHeaders,
  generateApiKey,
  hashApiKeySecret,
  MIN_ARGON2ID_MEMORY_KIB,
  parseApiKey,
  verifyApiKeySecret,
} from '@vajra/auth';

describe('@vajra/auth api-key utilities', () => {
  it('generates opaque keys matching the strict wire format and round-trips through parseApiKey', () => {
    const generated = generateApiKey();
    expect(generated.keyPrefix).toMatch(/^[a-f0-9]{16}$/);
    expect(generated.keySecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(generated.plaintextKey).toBe(`vajra_${generated.keyPrefix}_${generated.keySecret}`);

    const parsed = parseApiKey(generated.plaintextKey);
    expect(parsed).toEqual({
      keyPrefix: generated.keyPrefix,
      keySecret: generated.keySecret,
    });
  });

  it('rejects malformed API key strings', () => {
    expect(parseApiKey('')).toBeNull();
    expect(parseApiKey('vajra_short_secret')).toBeNull();
    expect(parseApiKey(`vajra_${'A'.repeat(16)}_${'a'.repeat(43)}`)).toBeNull();
    expect(parseApiKey(`vajra_${'a'.repeat(16)}_${'a'.repeat(42)}`)).toBeNull();
    expect(parseApiKey(`vajra_${'a'.repeat(16)}_${'a'.repeat(43)}\n`)).toBeNull();
    expect(parseApiKey(`sk_${'a'.repeat(16)}_${'a'.repeat(43)}`)).toBeNull();
  });

  it('extracts from Bearer or x-api-key and rejects conflicting headers', () => {
    const key = generateApiKey().plaintextKey;
    expect(extractApiKeyFromHeaders({ Authorization: `Bearer ${key}` })).toEqual({
      ok: true,
      rawKey: key,
    });
    expect(extractApiKeyFromHeaders({ authorization: `bearer ${key}` })).toEqual({
      ok: true,
      rawKey: key,
    });
    expect(extractApiKeyFromHeaders({ 'X-API-Key': key })).toEqual({
      ok: true,
      rawKey: key,
    });
    expect(extractApiKeyFromHeaders({ authorization: `Bearer ${key}`, 'x-api-key': key })).toEqual({
      ok: true,
      rawKey: key,
    });
    expect(
      extractApiKeyFromHeaders({
        authorization: `Bearer ${key}`,
        'x-api-key': generateApiKey().plaintextKey,
      }),
    ).toEqual({ ok: false, reason: 'conflicting_headers' });
    expect(
      extractApiKeyFromHeaders({
        authorization: 'Basic abc123',
        'x-api-key': key,
      }),
    ).toEqual({ ok: false, reason: 'conflicting_headers' });
    expect(extractApiKeyFromHeaders({ authorization: 'Basic abc123' })).toEqual({
      ok: false,
      reason: 'missing_key',
    });
    expect(extractApiKeyFromHeaders({})).toEqual({ ok: false, reason: 'missing_key' });
  });

  it('hashes and verifies secrets with Argon2id and enforces minimum parameter floors', async () => {
    const generated = generateApiKey();
    const keyHash = await hashApiKeySecret(generated.keySecret);
    expect(keyHash.startsWith('$argon2id$')).toBe(true);
    expect(await verifyApiKeySecret(keyHash, generated.keySecret)).toBe(true);
    expect(await verifyApiKeySecret(keyHash, generateApiKey().keySecret)).toBe(false);
    expect(await verifyApiKeySecret('not-a-valid-hash', generated.keySecret)).toBe(false);
    expect(await verifyApiKeySecret('$argon2i$fake', generated.keySecret)).toBe(false);

    await expect(
      hashApiKeySecret(generated.keySecret, { memoryCost: MIN_ARGON2ID_MEMORY_KIB - 1 }),
    ).rejects.toThrow(/memoryCost/);
    await expect(hashApiKeySecret(generated.keySecret, { timeCost: 1 })).rejects.toThrow(
      /timeCost/,
    );
  });
});
