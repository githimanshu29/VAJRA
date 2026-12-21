import { and, eq } from 'drizzle-orm';
import type pg from 'pg';
import { providerPolicySchema, type ProviderPolicy } from '@vajra/shared-types';
import { providerPolicies } from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

export interface ProviderPolicyRepository {
  getProviderPolicy(tenantId: string, applicationId: string): Promise<ProviderPolicy | null>;
}

function mapProviderPolicy(row: typeof providerPolicies.$inferSelect): ProviderPolicy {
  return providerPolicySchema.parse({
    tenantId: row.tenantId,
    applicationId: row.applicationId,
    allowedProviders: [...row.allowedProviders],
    allowedFallbackProviders: [...row.allowedFallbackProviders],
    policyVersion: row.policyVersion,
    enabled: row.enabled,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  });
}

/**
 * PostgreSQL/Drizzle read-only runtime repository for `public.provider_policies`.
 * Always executes inside `withTenantTransaction` under `app_runtime` FORCE RLS.
 * Runtime code has SELECT-only privileges and cannot modify authorization policies.
 */
export function createPostgresProviderPolicyRepository(pool: pg.Pool): ProviderPolicyRepository {
  return {
    async getProviderPolicy(
      tenantId: string,
      applicationId: string,
    ): Promise<ProviderPolicy | null> {
      const row = await withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(providerPolicies)
          .where(
            and(
              eq(providerPolicies.tenantId, tenantId),
              eq(providerPolicies.applicationId, applicationId),
            ),
          )
          .limit(1);
        return rows[0];
      });
      return row !== undefined ? mapProviderPolicy(row) : null;
    },
  };
}

/**
 * Explicit in-memory policy store for unit tests and synthetic evaluations.
 * Never bypasses tenant/application matching or validation.
 */
export function createInMemoryProviderPolicyRepository(
  initialPolicies: readonly ProviderPolicy[],
): ProviderPolicyRepository {
  const map = new Map<string, ProviderPolicy>();
  for (const policy of initialPolicies) {
    const validated = providerPolicySchema.parse(policy);
    map.set(`${validated.tenantId}:${validated.applicationId}`, validated);
  }
  return {
    getProviderPolicy(tenantId: string, applicationId: string): Promise<ProviderPolicy | null> {
      return Promise.resolve(map.get(`${tenantId}:${applicationId}`) ?? null);
    },
  };
}
