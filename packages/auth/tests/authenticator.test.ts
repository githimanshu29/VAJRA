import { beforeAll, describe, expect, it, vi } from 'vitest';
import {
  authenticateApiKey,
  generateApiKey,
  hashApiKeySecret,
  type ApiKeyLookupRecord,
  type ApiKeyLookupRepository,
} from '@vajra/auth';

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const APP_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const KEY_ID = 'aaaa1111-1111-4111-8111-111111111111';
const FIXED_NOW = new Date('2026-12-21T00:00:00.000Z');

describe('@vajra/auth authenticateApiKey', () => {
  const generated = generateApiKey();
  let keyHash: string;

  beforeAll(async () => {
    keyHash = await hashApiKeySecret(generated.keySecret);
  });

  function makeRecord(overrides: Partial<ApiKeyLookupRecord> = {}): ApiKeyLookupRecord {
    return {
      apiKeyId: KEY_ID,
      tenantId: TENANT_ID,
      applicationId: APP_ID,
      keyHash,
      scopes: ['chat:complete', 'requests:read'],
      allowedPurposes: ['support_chat'],
      keyStatus: 'active',
      expiresAt: null,
      rotationExpiresAt: null,
      tenantStatus: 'active',
      applicationStatus: 'active',
      ...overrides,
    };
  }

  function makeRepo(record: ApiKeyLookupRecord | null) {
    const findByPrefix = vi.fn(() => Promise.resolve(record));
    const repository: ApiKeyLookupRepository = { findByPrefix };
    return { repository, findByPrefix };
  }

  it('rejects missing, malformed, and unknown keys without unnecessary lookups', async () => {
    const { repository, findByPrefix } = makeRepo(null);
    expect(await authenticateApiKey({ rawKey: undefined, repository })).toEqual({
      ok: false,
      reason: 'missing_key',
    });
    expect(await authenticateApiKey({ rawKey: 'invalid-key', repository })).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    expect(findByPrefix).not.toHaveBeenCalled();

    expect(await authenticateApiKey({ rawKey: generated.plaintextKey, repository })).toEqual({
      ok: false,
      reason: 'unknown_key',
    });
    expect(findByPrefix).toHaveBeenCalledWith(generated.keyPrefix);
  });

  it('verifies Argon2id secret before revealing revoked/suspended statuses', async () => {
    const wrongKey = `vajra_${generated.keyPrefix}_${generateApiKey().keySecret}`;
    const { repository } = makeRepo(
      makeRecord({ keyStatus: 'revoked', tenantStatus: 'suspended' }),
    );
    expect(await authenticateApiKey({ rawKey: wrongKey, repository })).toEqual({
      ok: false,
      reason: 'invalid_secret',
    });
  });

  it('authenticates active and valid-grace rotating keys and omits keyHash from context', async () => {
    const validGrace = new Date(FIXED_NOW.getTime() + 60_000);
    for (const [status, rotationExpiresAt] of [
      ['active', null],
      ['rotating', validGrace],
    ] as const) {
      const { repository } = makeRepo(makeRecord({ keyStatus: status, rotationExpiresAt }));
      const result = await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository,
        requiredScopes: ['chat:complete'],
        now: FIXED_NOW,
      });
      expect(result).toEqual({
        ok: true,
        context: {
          apiKeyId: KEY_ID,
          tenantId: TENANT_ID,
          applicationId: APP_ID,
          scopes: ['chat:complete', 'requests:read'],
          allowedPurposes: ['support_chat'],
          keyStatus: status,
          authenticatedAt: FIXED_NOW.toISOString(),
        },
      });
      expect(JSON.stringify(result)).not.toContain('$argon2id$');
    }
  });

  it('rejects rotating keys without an unexpired rotation grace period', async () => {
    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ keyStatus: 'rotating', rotationExpiresAt: null }))
          .repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_expired' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ keyStatus: 'rotating', rotationExpiresAt: FIXED_NOW }))
          .repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_expired' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(
          makeRecord({
            keyStatus: 'rotating',
            rotationExpiresAt: new Date(FIXED_NOW.getTime() - 1000),
          }),
        ).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_expired' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(
          makeRecord({
            keyStatus: 'rotating',
            expiresAt: new Date(FIXED_NOW.getTime() - 1000),
            rotationExpiresAt: new Date(FIXED_NOW.getTime() + 60_000),
          }),
        ).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_expired' });
  });

  it('rejects inactive tenant, disabled app, revoked/expired key, missing scope, and corrupt records', async () => {
    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ tenantStatus: 'suspended' })).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'tenant_inactive' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ applicationStatus: 'disabled' })).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'application_disabled' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ keyStatus: 'revoked' })).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_revoked' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ keyStatus: 'expired' })).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_expired' });

    // Exact boundary: expiresAt === now is expired.
    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ expiresAt: FIXED_NOW })).repository,
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'key_expired' });

    expect(
      await authenticateApiKey({
        rawKey: generated.plaintextKey,
        repository: makeRepo(makeRecord({ scopes: ['requests:read'] })).repository,
        requiredScopes: ['chat:complete'],
        now: FIXED_NOW,
      }),
    ).toEqual({ ok: false, reason: 'insufficient_scope' });

    const corruptRepo: ApiKeyLookupRepository = {
      findByPrefix: () => Promise.resolve({ bad: true } as unknown as ApiKeyLookupRecord),
    };
    expect(
      await authenticateApiKey({ rawKey: generated.plaintextKey, repository: corruptRepo }),
    ).toEqual({
      ok: false,
      reason: 'invalid_lookup_record',
    });
  });
});
