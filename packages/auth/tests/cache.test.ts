import { describe, expect, it, vi } from 'vitest';
import {
  authenticateApiKey,
  createVerifiedKeyCache,
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const APP_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_ID = 'aaaa1111-1111-4111-8111-111111111111';

describe('@vajra/auth VerifiedKeyCache', () => {
  it('avoids repeated DB lookups and Argon2id verifies when TTL > 0, then invalidates cleanly', async () => {
    const key = generateApiKey();
    const keyHash = await hashApiKeySecret(key.keySecret);
    const record: ApiKeyLookupRecord = {
      apiKeyId: KEY_ID,
      tenantId: TENANT_ID,
      applicationId: APP_ID,
      keyHash,
      scopes: ['chat:complete'],
      allowedPurposes: ['support_chat'],
      keyStatus: 'active',
      expiresAt: null,
      rotationExpiresAt: null,
      tenantStatus: 'active',
      applicationStatus: 'active',
    };
    const findByPrefix = vi.fn(() => Promise.resolve(record));
    const repository: ApiKeyLookupRepository = { findByPrefix };
    const cache = createVerifiedKeyCache({ ttlMs: 30_000, maxEntries: 10 });
    const t0 = new Date('2026-12-21T00:00:00.000Z');

    const first = await authenticateApiKey({
      rawKey: key.plaintextKey,
      repository,
      requiredScopes: ['chat:complete'],
      cache,
      now: t0,
    });
    expect(first.ok).toBe(true);
    expect(findByPrefix).toHaveBeenCalledTimes(1);

    // Second call within TTL hits cache (no DB call, no Argon2id).
    const second = await authenticateApiKey({
      rawKey: key.plaintextKey,
      repository,
      requiredScopes: ['chat:complete'],
      cache,
      now: new Date(t0.getTime() + 5_000),
    });
    expect(second.ok).toBe(true);
    expect(findByPrefix).toHaveBeenCalledTimes(1);

    // Scope check is still enforced on cached context.
    const missingScope = await authenticateApiKey({
      rawKey: key.plaintextKey,
      repository,
      requiredScopes: ['audit:read'],
      cache,
      now: new Date(t0.getTime() + 5_000),
    });
    expect(missingScope).toEqual({ ok: false, reason: 'insufficient_scope' });
    expect(findByPrefix).toHaveBeenCalledTimes(1);

    // Mutating returned allowedPurposes must not poison the cached allowlist.
    if (second.ok) {
      second.context.allowedPurposes.push('injected_purpose');
    }
    const third = await authenticateApiKey({
      rawKey: key.plaintextKey,
      repository,
      requiredScopes: ['chat:complete'],
      cache,
      now: new Date(t0.getTime() + 5_500),
    });
    expect(third.ok).toBe(true);
    if (third.ok) {
      expect(third.context.allowedPurposes).toEqual(['support_chat']);
    }
    expect(findByPrefix).toHaveBeenCalledTimes(1);

    // Invalidation forces fresh lookup.
    cache.invalidateByKeyId(KEY_ID);
    const afterInvalidate = await authenticateApiKey({
      rawKey: key.plaintextKey,
      repository,
      cache,
      now: new Date(t0.getTime() + 6_000),
    });
    expect(afterInvalidate.ok).toBe(true);
    expect(findByPrefix).toHaveBeenCalledTimes(2);

    // TTL expiry forces fresh lookup.
    const afterExpiry = await authenticateApiKey({
      rawKey: key.plaintextKey,
      repository,
      cache,
      now: new Date(t0.getTime() + 40_000),
    });
    expect(afterExpiry.ok).toBe(true);
    expect(findByPrefix).toHaveBeenCalledTimes(3);
  });

  it('disables caching completely when ttlMs === 0', () => {
    const key = generateApiKey();
    const cache = createVerifiedKeyCache({ ttlMs: 0 });
    cache.set(key.keyPrefix, key.keySecret, {
      apiKeyId: KEY_ID,
      tenantId: TENANT_ID,
      applicationId: APP_ID,
      scopes: ['chat:complete'],
      allowedPurposes: [],
      keyStatus: 'active',
      authenticatedAt: new Date().toISOString(),
    });
    expect(cache.get(key.keyPrefix, key.keySecret)).toBeNull();
  });
});
