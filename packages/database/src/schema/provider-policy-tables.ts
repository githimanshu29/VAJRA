import { sql } from 'drizzle-orm';
import {
  boolean,
  check,
  foreignKey,
  index,
  pgTable,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';
import { applications, tenants } from './tables.js';

export const providerPolicies = pgTable(
  'provider_policies',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    applicationId: uuid('application_id').notNull(),
    allowedProviders: text('allowed_providers')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    allowedFallbackProviders: text('allowed_fallback_providers')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    policyVersion: text('policy_version').notNull().default('v1'),
    enabled: boolean('enabled').notNull().default(true),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('provider_policies_tenant_app_uq').on(table.tenantId, table.applicationId),
    foreignKey({
      name: 'provider_policies_tenant_app_fk',
      columns: [table.tenantId, table.applicationId],
      foreignColumns: [applications.tenantId, applications.id],
    }).onDelete('restrict'),
    check(
      'provider_policies_version_nonempty_chk',
      sql`length(btrim(${table.policyVersion})) > 0 AND length(${table.policyVersion}) <= 64`,
    ),
    check(
      'provider_policies_allowed_valid_chk',
      sql`array_position(${table.allowedProviders}, NULL) IS NULL AND array_position(${table.allowedProviders}, '') IS NULL`,
    ),
    check(
      'provider_policies_fallback_valid_chk',
      sql`array_position(${table.allowedFallbackProviders}, NULL) IS NULL AND array_position(${table.allowedFallbackProviders}, '') IS NULL`,
    ),
    index('provider_policies_tenant_idx').on(table.tenantId),
  ],
);
