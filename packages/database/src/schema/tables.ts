import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import {
  actorTypeEnum,
  apiKeyStatusEnum,
  appEnvironmentEnum,
  applicationStatusEnum,
  consentStatusEnum,
  decisionLevelEnum,
  decisionRouteEnum,
  memberRoleEnum,
  memberStatusEnum,
  requestStatusEnum,
  tenantStatusEnum,
} from './enums.js';

export const tenants = pgTable('tenants', {
  id: uuid('id').defaultRandom().primaryKey(),
  slug: text('slug').notNull().unique(),
  displayName: text('display_name').notNull(),
  status: tenantStatusEnum('status').notNull().default('active'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const tenantMembers = pgTable(
  'tenant_members',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    email: text('email').notNull(),
    role: memberRoleEnum('role').notNull(),
    status: memberStatusEnum('status').notNull().default('invited'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('tenant_members_tenant_id_id_uq').on(table.tenantId, table.id),
    uniqueIndex('tenant_members_tenant_email_uq').on(table.tenantId, table.email),
    index('tenant_members_tenant_idx').on(table.tenantId),
  ],
);

export const applications = pgTable(
  'applications',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    name: text('name').notNull(),
    slug: text('slug').notNull(),
    environment: appEnvironmentEnum('environment').notNull().default('development'),
    status: applicationStatusEnum('status').notNull().default('active'),
    allowedPurposes: text('allowed_purposes')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('applications_tenant_id_id_uq').on(table.tenantId, table.id),
    uniqueIndex('applications_tenant_slug_uq').on(table.tenantId, table.slug),
    check(
      'applications_allowed_purposes_valid_chk',
      sql`array_position(${table.allowedPurposes}, NULL) IS NULL AND array_position(${table.allowedPurposes}, '') IS NULL`,
    ),
    index('applications_tenant_idx').on(table.tenantId),
  ],
);

export const apiKeys = pgTable(
  'api_keys',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    applicationId: uuid('application_id').notNull(),
    keyPrefix: text('key_prefix').notNull().unique(),
    // Argon2id hash only — plaintext secrets are never persisted.
    keyHash: text('key_hash').notNull(),
    label: text('label').notNull(),
    scopes: text('scopes')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    status: apiKeyStatusEnum('status').notNull().default('active'),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    rotationExpiresAt: timestamp('rotation_expires_at', { withTimezone: true }),
    rotatedFromKeyId: uuid('rotated_from_key_id'),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('api_keys_tenant_id_id_uq').on(table.tenantId, table.id),
    foreignKey({
      name: 'api_keys_tenant_app_fk',
      columns: [table.tenantId, table.applicationId],
      foreignColumns: [applications.tenantId, applications.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'api_keys_rotated_from_same_tenant_fk',
      columns: [table.tenantId, table.rotatedFromKeyId],
      foreignColumns: [table.tenantId, table.id],
    }).onDelete('restrict'),
    check(
      'api_keys_rotating_requires_expiry_chk',
      sql`${table.status} <> 'rotating' OR ${table.rotationExpiresAt} IS NOT NULL`,
    ),
    index('api_keys_tenant_idx').on(table.tenantId),
    index('api_keys_tenant_app_idx').on(table.tenantId, table.applicationId),
  ],
);

export const consentRecords = pgTable(
  'consent_records',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    // Opaque pseudonymous subject reference — never store raw PII here.
    subjectRef: text('subject_ref').notNull(),
    purpose: text('purpose').notNull(),
    status: consentStatusEnum('status').notNull(),
    source: text('source').notNull(),
    grantedAt: timestamp('granted_at', { withTimezone: true }),
    withdrawnAt: timestamp('withdrawn_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    metadata: jsonb('metadata')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('consent_records_tenant_id_id_uq').on(table.tenantId, table.id),
    index('consent_records_tenant_subject_purpose_idx').on(
      table.tenantId,
      table.subjectRef,
      table.purpose,
    ),
  ],
);

export const processingRequests = pgTable(
  'processing_requests',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    applicationId: uuid('application_id').notNull(),
    apiKeyId: uuid('api_key_id').notNull(),
    correlationId: text('correlation_id').notNull(),
    idempotencyKey: text('idempotency_key'),
    // SHA-256 fingerprint of canonicalized request payload (no raw prompt stored).
    requestHash: text('request_hash'),
    // Keyed tenant-scoped HMAC-SHA256 pseudonym (dp_v1_<64hex>) — never raw PII.
    dataPrincipalRef: text('data_principal_ref'),
    status: requestStatusEnum('status').notNull().default('received'),
    route: decisionRouteEnum('route'),
    model: text('model').notNull(),
    purpose: text('purpose'),
    httpStatus: integer('http_status'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    completedAt: timestamp('completed_at', { withTimezone: true }),
  },
  (table) => [
    unique('processing_requests_tenant_id_id_uq').on(table.tenantId, table.id),
    uniqueIndex('processing_requests_tenant_idempotency_uq').on(
      table.tenantId,
      table.idempotencyKey,
    ),
    foreignKey({
      name: 'processing_requests_tenant_app_fk',
      columns: [table.tenantId, table.applicationId],
      foreignColumns: [applications.tenantId, applications.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'processing_requests_tenant_api_key_fk',
      columns: [table.tenantId, table.apiKeyId],
      foreignColumns: [apiKeys.tenantId, apiKeys.id],
    }).onDelete('restrict'),
    check(
      'processing_requests_principal_ref_chk',
      sql`${table.dataPrincipalRef} IS NULL OR ${table.dataPrincipalRef} ~ '^dp_v1_[a-f0-9]{64}$'`,
    ),
    index('processing_requests_tenant_created_idx').on(table.tenantId, table.createdAt),
    index('processing_requests_tenant_principal_idx')
      .on(table.tenantId, table.dataPrincipalRef)
      .where(sql`${table.dataPrincipalRef} IS NOT NULL`),
  ],
);

export const securityDecisions = pgTable(
  'security_decisions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    requestId: uuid('request_id').notNull(),
    baseDecision: decisionLevelEnum('base_decision').notNull(),
    finalDecision: decisionLevelEnum('final_decision').notNull(),
    route: decisionRouteEnum('route').notNull(),
    policyVersion: text('policy_version').notNull(),
    reasonCode: text('reason_code').notNull(),
    ruleIds: text('rule_ids')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('security_decisions_tenant_id_id_uq').on(table.tenantId, table.id),
    foreignKey({
      name: 'security_decisions_tenant_request_fk',
      columns: [table.tenantId, table.requestId],
      foreignColumns: [processingRequests.tenantId, processingRequests.id],
    }).onDelete('restrict'),
    check(
      'security_decisions_monotonic_chk',
      sql`public.vajra_decision_rank(${table.finalDecision}) >= public.vajra_decision_rank(${table.baseDecision})`,
    ),
    index('security_decisions_tenant_request_idx').on(table.tenantId, table.requestId),
  ],
);

export const auditEvents = pgTable(
  'audit_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    requestId: uuid('request_id'),
    correlationId: text('correlation_id').notNull(),
    eventType: text('event_type').notNull(),
    outcome: text('outcome').notNull(),
    actorType: actorTypeEnum('actor_type').notNull(),
    actorId: uuid('actor_id'),
    policyVersion: text('policy_version'),
    // Privacy-safe structured metadata only — no raw prompt content or PII.
    metadata: jsonb('metadata')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    foreignKey({
      name: 'audit_events_tenant_request_fk',
      columns: [table.tenantId, table.requestId],
      foreignColumns: [processingRequests.tenantId, processingRequests.id],
    }).onDelete('restrict'),
    index('audit_events_tenant_created_idx').on(table.tenantId, table.createdAt),
  ],
);
