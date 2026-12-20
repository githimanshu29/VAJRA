import { parseApiKey, verifyApiKeySecret } from './api-key.js';
import type { ApiKeyLookupRepository } from './repository.js';
import { apiKeyLookupRecordSchema, type ApiKeyAuthResult } from './types.js';

export interface AuthenticateApiKeyInput {
  readonly rawKey: string | undefined;
  readonly repository: ApiKeyLookupRepository;
  readonly requiredScopes?: readonly string[] | undefined;
  readonly now?: Date | undefined;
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
 * 2. Look up by unique prefix only; reject unknown prefixes without Argon2id CPU work.
 * 3. Verify Argon2id secret BEFORE checking key/tenant/app status so unauthenticated
 *    callers cannot enumerate revoked keys or suspended tenants via prefix probes.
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

  const rawRecord = await input.repository.findByPrefix(parsedKey.keyPrefix);
  if (rawRecord === null) {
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

  const now = input.now ?? new Date();
  if (record.expiresAt !== null && record.expiresAt.getTime() <= now.getTime()) {
    return { ok: false, reason: 'key_expired' };
  }

  // Rotating keys require an explicit, unexpired grace period (fail closed if unset).
  if (record.keyStatus === 'rotating') {
    if (record.rotationExpiresAt === null || record.rotationExpiresAt.getTime() <= now.getTime()) {
      return { ok: false, reason: 'key_expired' };
    }
  }

  if (!hasRequiredScopes(record.scopes, input.requiredScopes ?? [])) {
    return { ok: false, reason: 'insufficient_scope' };
  }

  return {
    ok: true,
    context: {
      apiKeyId: record.apiKeyId,
      tenantId: record.tenantId,
      applicationId: record.applicationId,
      scopes: [...record.scopes],
      keyStatus: record.keyStatus,
      authenticatedAt: now.toISOString(),
    },
  };
}
