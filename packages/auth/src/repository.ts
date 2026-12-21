import type pg from 'pg';
import { withClearedTenantTransaction } from '@vajra/database';
import { apiKeyLookupRecordSchema, type ApiKeyLookupRecord } from './types.js';

export interface ApiKeyLookupRepository {
  findByPrefix(keyPrefix: string): Promise<ApiKeyLookupRecord | null>;
}

interface RawLookupRow {
  readonly api_key_id: unknown;
  readonly tenant_id: unknown;
  readonly application_id: unknown;
  readonly key_hash: unknown;
  readonly scopes: unknown;
  readonly key_status: unknown;
  readonly expires_at: unknown;
  readonly rotation_expires_at: unknown;
  readonly tenant_status: unknown;
  readonly application_status: unknown;
  readonly allowed_purposes: unknown;
}

/**
 * Looks up a single API key credential via the narrow SECURITY DEFINER function
 * `public.vajra_auth_lookup_api_key(text)` under a cleared tenant context.
 * Never grants BYPASSRLS or cross-tenant table access to `app_runtime`.
 */
export function createPostgresApiKeyLookupRepository(pool: pg.Pool): ApiKeyLookupRepository {
  return {
    async findByPrefix(keyPrefix: string): Promise<ApiKeyLookupRecord | null> {
      const result = await withClearedTenantTransaction(pool, ({ client }) =>
        client.query<RawLookupRow>(
          `SELECT
             api_key_id,
             tenant_id,
             application_id,
             key_hash,
             scopes,
             key_status,
             expires_at,
             rotation_expires_at,
             tenant_status,
             application_status,
             allowed_purposes
           FROM public.vajra_auth_lookup_api_key($1);`,
          [keyPrefix],
        ),
      );

      const row = result.rows[0];
      if (row === undefined) {
        return null;
      }

      const parsed = apiKeyLookupRecordSchema.safeParse({
        apiKeyId: row.api_key_id,
        tenantId: row.tenant_id,
        applicationId: row.application_id,
        keyHash: row.key_hash,
        scopes: row.scopes,
        keyStatus: row.key_status,
        expiresAt:
          row.expires_at === null || row.expires_at instanceof Date ? row.expires_at : undefined,
        rotationExpiresAt:
          row.rotation_expires_at === null || row.rotation_expires_at instanceof Date
            ? row.rotation_expires_at
            : undefined,
        tenantStatus: row.tenant_status,
        applicationStatus: row.application_status,
        allowedPurposes: row.allowed_purposes,
      });

      if (!parsed.success) {
        throw new Error('Credential lookup returned an invalid record shape.');
      }

      return parsed.data;
    },
  };
}
