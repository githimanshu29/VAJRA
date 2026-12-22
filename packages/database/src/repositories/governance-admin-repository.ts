import { and, eq } from 'drizzle-orm';
import type pg from 'pg';
import {
  applicationPurposesResponseSchema,
  providerPolicySchema,
  type ApplicationPurposesResponse,
  type ProviderPolicy,
} from '@vajra/shared-types';
import { applications, providerPolicies } from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

export interface UpsertProviderPolicyInput {
  readonly tenantId: string;
  readonly applicationId: string;
  readonly allowedProviders: readonly string[];
  readonly allowedFallbackProviders: readonly string[];
  readonly policyVersion: string;
  readonly enabled: boolean;
}

export interface UpdateApplicationPurposesInput {
  readonly tenantId: string;
  readonly applicationId: string;
  readonly allowedPurposes: readonly string[];
}

export interface GovernancePolicyReadRepository {
  getProviderPolicy(tenantId: string, applicationId: string): Promise<ProviderPolicy | null>;
  getApplicationPurposes(
    tenantId: string,
    applicationId: string,
  ): Promise<ApplicationPurposesResponse | null>;
}

export interface GovernancePolicyAdminRepository {
  upsertProviderPolicy(input: UpsertProviderPolicyInput): Promise<ProviderPolicy | null>;
  updateApplicationPurposes(
    input: UpdateApplicationPurposesInput,
  ): Promise<ApplicationPurposesResponse | null>;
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

function mapApplicationPurposes(row: {
  readonly tenantId: string;
  readonly id: string;
  readonly allowedPurposes: readonly string[];
  readonly updatedAt: Date;
}): ApplicationPurposesResponse {
  return applicationPurposesResponseSchema.parse({
    tenantId: row.tenantId,
    applicationId: row.id,
    allowedPurposes: [...row.allowedPurposes],
    updatedAt: row.updatedAt.toISOString(),
  });
}

/**
 * Read-only governance metadata repository safe to run under `app_runtime` FORCE RLS.
 */
export function createPostgresGovernancePolicyReadRepository(
  pool: pg.Pool,
): GovernancePolicyReadRepository {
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

    async getApplicationPurposes(
      tenantId: string,
      applicationId: string,
    ): Promise<ApplicationPurposesResponse | null> {
      const row = await withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select({
            tenantId: applications.tenantId,
            id: applications.id,
            allowedPurposes: applications.allowedPurposes,
            updatedAt: applications.updatedAt,
          })
          .from(applications)
          .where(and(eq(applications.tenantId, tenantId), eq(applications.id, applicationId)))
          .limit(1);
        return rows[0];
      });
      return row !== undefined ? mapApplicationPurposes(row) : null;
    },
  };
}

/**
 * Privileged governance writer repository intended STRICTLY for a `governance_admin` pool
 * (never `app_runtime`). Always executes inside `withTenantTransaction` under FORCE RLS
 * and returns `null` if `applicationId` does not exist within `tenantId`.
 */
export function createPostgresGovernanceAdminRepository(
  adminPool: pg.Pool,
): GovernancePolicyAdminRepository {
  return {
    async upsertProviderPolicy(input: UpsertProviderPolicyInput): Promise<ProviderPolicy | null> {
      const allowedProviders = [...new Set(input.allowedProviders)];
      const allowedFallbackProviders = [...new Set(input.allowedFallbackProviders)];
      return withTenantTransaction(adminPool, input.tenantId, async ({ db }) => {
        const appRows = await db
          .select({ id: applications.id })
          .from(applications)
          .where(
            and(
              eq(applications.tenantId, input.tenantId),
              eq(applications.id, input.applicationId),
            ),
          )
          .limit(1);
        if (appRows[0] === undefined) {
          return null;
        }
        const now = new Date();
        const rows = await db
          .insert(providerPolicies)
          .values({
            tenantId: input.tenantId,
            applicationId: input.applicationId,
            allowedProviders,
            allowedFallbackProviders,
            policyVersion: input.policyVersion,
            enabled: input.enabled,
            updatedAt: now,
          })
          .onConflictDoUpdate({
            target: [providerPolicies.tenantId, providerPolicies.applicationId],
            set: {
              allowedProviders,
              allowedFallbackProviders,
              policyVersion: input.policyVersion,
              enabled: input.enabled,
              updatedAt: now,
            },
          })
          .returning();
        return rows[0] !== undefined ? mapProviderPolicy(rows[0]) : null;
      });
    },

    async updateApplicationPurposes(
      input: UpdateApplicationPurposesInput,
    ): Promise<ApplicationPurposesResponse | null> {
      const allowedPurposes = [...new Set(input.allowedPurposes)];
      return withTenantTransaction(adminPool, input.tenantId, async ({ db }) => {
        const rows = await db
          .update(applications)
          .set({
            allowedPurposes,
            updatedAt: new Date(),
          })
          .where(
            and(
              eq(applications.tenantId, input.tenantId),
              eq(applications.id, input.applicationId),
            ),
          )
          .returning({
            tenantId: applications.tenantId,
            id: applications.id,
            allowedPurposes: applications.allowedPurposes,
            updatedAt: applications.updatedAt,
          });
        return rows[0] !== undefined ? mapApplicationPurposes(rows[0]) : null;
      });
    },
  };
}

export function createInMemoryGovernanceAdminRepository(options: {
  readonly applications: readonly {
    readonly tenantId: string;
    readonly applicationId: string;
    readonly allowedPurposes: readonly string[];
  }[];
  readonly policies?: readonly ProviderPolicy[] | undefined;
}): GovernancePolicyReadRepository & GovernancePolicyAdminRepository {
  const apps = new Map<string, ApplicationPurposesResponse>();
  const now = new Date().toISOString();
  for (const app of options.applications) {
    apps.set(
      `${app.tenantId}:${app.applicationId}`,
      applicationPurposesResponseSchema.parse({
        tenantId: app.tenantId,
        applicationId: app.applicationId,
        allowedPurposes: [...new Set(app.allowedPurposes)],
        updatedAt: now,
      }),
    );
  }
  const policies = new Map<string, ProviderPolicy>();
  for (const policy of options.policies ?? []) {
    const valid = providerPolicySchema.parse(policy);
    policies.set(`${valid.tenantId}:${valid.applicationId}`, valid);
  }

  return {
    getProviderPolicy(tenantId, applicationId): Promise<ProviderPolicy | null> {
      const item = policies.get(`${tenantId}:${applicationId}`);
      return Promise.resolve(item !== undefined ? structuredClone(item) : null);
    },
    getApplicationPurposes(tenantId, applicationId): Promise<ApplicationPurposesResponse | null> {
      const item = apps.get(`${tenantId}:${applicationId}`);
      return Promise.resolve(item !== undefined ? structuredClone(item) : null);
    },
    upsertProviderPolicy(input): Promise<ProviderPolicy | null> {
      const key = `${input.tenantId}:${input.applicationId}`;
      if (!apps.has(key)) {
        return Promise.resolve(null);
      }
      const existing = policies.get(key);
      const ts = new Date().toISOString();
      const updated = providerPolicySchema.parse({
        tenantId: input.tenantId,
        applicationId: input.applicationId,
        allowedProviders: [...new Set(input.allowedProviders)],
        allowedFallbackProviders: [...new Set(input.allowedFallbackProviders)],
        policyVersion: input.policyVersion,
        enabled: input.enabled,
        createdAt: existing?.createdAt ?? ts,
        updatedAt: ts,
      });
      policies.set(key, updated);
      return Promise.resolve(structuredClone(updated));
    },
    updateApplicationPurposes(input): Promise<ApplicationPurposesResponse | null> {
      const key = `${input.tenantId}:${input.applicationId}`;
      if (!apps.has(key)) {
        return Promise.resolve(null);
      }
      const updated = applicationPurposesResponseSchema.parse({
        tenantId: input.tenantId,
        applicationId: input.applicationId,
        allowedPurposes: [...new Set(input.allowedPurposes)],
        updatedAt: new Date().toISOString(),
      });
      apps.set(key, updated);
      return Promise.resolve(structuredClone(updated));
    },
  };
}
