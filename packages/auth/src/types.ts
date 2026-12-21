import { z } from 'zod';

export const apiKeyStatusSchema = z.enum(['active', 'rotating', 'revoked', 'expired']);
export type ApiKeyStatus = z.infer<typeof apiKeyStatusSchema>;

export const authTenantStatusSchema = z.enum(['active', 'suspended', 'offboarding']);
export type AuthTenantStatus = z.infer<typeof authTenantStatusSchema>;

export const authApplicationStatusSchema = z.enum(['active', 'disabled']);
export type AuthApplicationStatus = z.infer<typeof authApplicationStatusSchema>;

export const apiKeyLookupRecordSchema = z.strictObject({
  apiKeyId: z.uuid(),
  tenantId: z.uuid(),
  applicationId: z.uuid(),
  keyHash: z.string().min(1),
  scopes: z.array(z.string().min(1)),
  allowedPurposes: z.array(z.string().min(1).max(128)),
  keyStatus: apiKeyStatusSchema,
  expiresAt: z.date().nullable(),
  rotationExpiresAt: z.date().nullable(),
  tenantStatus: authTenantStatusSchema,
  applicationStatus: authApplicationStatusSchema,
});

export type ApiKeyLookupRecord = z.infer<typeof apiKeyLookupRecordSchema>;

/**
 * Verified identity context derived strictly from the database credential row.
 * Never includes keyHash or plaintext API key material.
 */
export const verifiedAuthContextSchema = z.strictObject({
  apiKeyId: z.uuid(),
  tenantId: z.uuid(),
  applicationId: z.uuid(),
  scopes: z.array(z.string().min(1)),
  allowedPurposes: z.array(z.string().min(1).max(128)),
  keyStatus: z.enum(['active', 'rotating']),
  authenticatedAt: z.iso.datetime(),
});

export type VerifiedAuthContext = z.infer<typeof verifiedAuthContextSchema>;

export type ApiKeyFailureReason =
  | 'missing_key'
  | 'conflicting_headers'
  | 'invalid_format'
  | 'unknown_key'
  | 'invalid_lookup_record'
  | 'invalid_secret'
  | 'tenant_inactive'
  | 'application_disabled'
  | 'key_revoked'
  | 'key_expired'
  | 'insufficient_scope';

export type ApiKeyAuthResult =
  | { readonly ok: true; readonly context: VerifiedAuthContext }
  | { readonly ok: false; readonly reason: ApiKeyFailureReason };
