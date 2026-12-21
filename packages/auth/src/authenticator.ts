import crypto from 'node:crypto';
import { hashApiKeySecret, parseApiKey, verifyApiKeySecret } from './api-key.js';
import type { VerifiedKeyCache } from './cache.js';
import type { ApiKeyLookupRepository } from './repository.js';
import { apiKeyLookupRecordSchema, type ApiKeyAuthResult } from './types.js';

export interface AuthenticateApiKeyInput {
  readonly rawKey: string | undefined;
  readonly repository: ApiKeyLookupRepository;
  readonly requiredScopes?: readonly string[] | undefined;
  readonly cache?: VerifiedKeyCache | undefined;
  readonly now?: Date | undefined;
}

let dummyHashPromise: Promise<string> | undefined;

/**
 * Generates a single dummy Argon2id digest with default parameters so unknown-prefix
 * requests perform comparable CPU work to known-prefix wrong-secret requests.
 */
function getDummyArgon2idHash(): Promise<string> {
  dummyHashPromise ??= hashApiKeySecret(crypto.randomBytes(32).toString('base64url'));
  return dummyHashPromise;
}

export function hasRequiredScopes(
  grantedScopes: readonly string[],
  requiredScopes: readonly string[],
): boolean {
  if (requiredScopes.length === 0) {
    return true;
  }
  const granted = new Set(grantedScopes);
  return requiredScopes.every((scope) => granted.has(scope));
}

/**
 * Authenticates an opaque VAJRA API key and resolves a tenant-bound context.
 *
 * Security order:
 * 1. Validate format before hitting DB or running Argon2id.
 * 2. Check optional short-TTL verified-key cache (disabled unless explicitly configured).
 * 3. Look up by unique prefix; unknown prefixes execute dummy Argon2id verify to reduce
 *    prefix-enumeration timing differences against known-prefix invalid-secret probes.
 * 4. Verify Argon2id secret BEFORE checking key/tenant/app status or rotation grace period.
 */
export async function authenticateApiKey(
  input: AuthenticateApiKeyInput,
): Promise<ApiKeyAuthResult> {
  if (input.rawKey === undefined || input.rawKey.length === 0) {
    return { ok: false, reason: 'missing_key' };
  }

  const parsedKey = parseApiKey(input.rawKey);
  if (parsedKey === null) {
    return { ok: false, reason: 'invalid_format' };
  }

  const now = input.now ?? new Date();
  const cachedContext = input.cache?.get(parsedKey.keyPrefix, parsedKey.keySecret, now.getTime());
  if (cachedContext !== undefined && cachedContext !== null) {
    if (!hasRequiredScopes(cachedContext.scopes, input.requiredScopes ?? [])) {
      return { ok: false, reason: 'insufficient_scope' };
    }
    return { ok: true, context: cachedContext };
  }

  const rawRecord = await input.repository.findByPrefix(parsedKey.keyPrefix);
  if (rawRecord === null) {
    // Equalize Argon2id work on unknown prefixes to resist timing-based prefix enumeration.
    await verifyApiKeySecret(await getDummyArgon2idHash(), parsedKey.keySecret);
    return { ok: false, reason: 'unknown_key' };
  }

  const validatedRecord = apiKeyLookupRecordSchema.safeParse(rawRecord);
  if (!validatedRecord.success) {
    return { ok: false, reason: 'invalid_lookup_record' };
  }
  const record = validatedRecord.data;

  const secretMatches = await verifyApiKeySecret(record.keyHash, parsedKey.keySecret);
  if (!secretMatches) {
    return { ok: false, reason: 'invalid_secret' };
  }

  if (record.tenantStatus !== 'active') {
    return { ok: false, reason: 'tenant_inactive' };
  }

  if (record.applicationStatus !== 'active') {
    return { ok: false, reason: 'application_disabled' };
  }

  if (record.keyStatus === 'revoked') {
    return { ok: false, reason: 'key_revoked' };
  }

  if (record.keyStatus === 'expired') {
    return { ok: false, reason: 'key_expired' };
  }

  if (record.expiresAt !== null && record.expiresAt.getTime() <= now.getTime()) {
    return { ok: false, reason: 'key_expired' };
  }

  // Rotating keys require an explicit, unexpired grace period (fail closed if unset).
  if (record.keyStatus === 'rotating') {
    if (record.rotationExpiresAt === null || record.rotationExpiresAt.getTime() <= now.getTime()) {
      return { ok: false, reason: 'key_expired' };
    }
  }

  const context = {
    apiKeyId: record.apiKeyId,
    tenantId: record.tenantId,
    applicationId: record.applicationId,
    scopes: [...record.scopes],
    allowedPurposes: [...record.allowedPurposes],
    keyStatus: record.keyStatus,
    authenticatedAt: now.toISOString(),
  };

  input.cache?.set(parsedKey.keyPrefix, parsedKey.keySecret, context, now.getTime());

  if (!hasRequiredScopes(context.scopes, input.requiredScopes ?? [])) {
    return { ok: false, reason: 'insufficient_scope' };
  }

  return { ok: true, context };
}
