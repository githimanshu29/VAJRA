import { sql } from 'drizzle-orm';
import {
  boolean,
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';
import type { DeletionStepResult } from '@vajra/shared-types';
import { apiKeys, applications, tenants } from './tables.js';

export const deletionJobs = pgTable(
  'deletion_jobs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    applicationId: uuid('application_id').notNull(),
    requestedByApiKeyId: uuid('requested_by_api_key_id').notNull(),
    correlationId: text('correlation_id').notNull(),
    traceId: text('trace_id'),
    idempotencyKey: text('idempotency_key').notNull(),
    dataPrincipalRef: text('data_principal_ref').notNull(),
    reasonCode: text('reason_code').notNull().default('data_principal_erasure'),
    status: text('status').notNull().default('queued'),
    attempts: integer('attempts').notNull().default(0),
    maxAttempts: integer('max_attempts').notNull().default(3),
    stepResults: jsonb('step_results')
      .$type<Record<string, DeletionStepResult>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    providerDeletionClaimed: boolean('provider_deletion_claimed').notNull().default(false),
    lastErrorCode: text('last_error_code'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
    completedAt: timestamp('completed_at', { withTimezone: true }),
  },
  (table) => [
    unique('deletion_jobs_tenant_idempotency_uq').on(table.tenantId, table.idempotencyKey),
    foreignKey({
      name: 'deletion_jobs_tenant_app_fk',
      columns: [table.tenantId, table.applicationId],
      foreignColumns: [applications.tenantId, applications.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'deletion_jobs_tenant_key_fk',
      columns: [table.tenantId, table.requestedByApiKeyId],
      foreignColumns: [apiKeys.tenantId, apiKeys.id],
    }).onDelete('restrict'),
    check(
      'deletion_jobs_principal_ref_chk',
      sql`${table.dataPrincipalRef} ~ '^dp_v1_[a-f0-9]{64}$'`,
    ),
    check(
      'deletion_jobs_status_chk',
      sql`${table.status} IN ('queued', 'running', 'completed', 'partial', 'failed', 'dead_letter')`,
    ),
    check(
      'deletion_jobs_attempts_chk',
      sql`${table.attempts} >= 0 AND ${table.maxAttempts} >= 1 AND ${table.maxAttempts} <= 20`,
    ),
    check('deletion_jobs_provider_claim_chk', sql`${table.providerDeletionClaimed} = false`),
    check(
      'deletion_jobs_trace_id_chk',
      sql`${table.traceId} IS NULL OR ${table.traceId} ~ '^[a-f0-9]{32}$'`,
    ),
    index('deletion_jobs_tenant_status_idx').on(table.tenantId, table.status, table.createdAt),
  ],
);

export const outboxEvents = pgTable(
  'outbox_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    jobType: text('job_type').notNull(),
    aggregateId: uuid('aggregate_id').notNull(),
    idempotencyKey: text('idempotency_key').notNull(),
    traceId: text('trace_id'),
    payload: jsonb('payload')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    status: text('status').notNull().default('pending'),
    attempts: integer('attempts').notNull().default(0),
    maxAttempts: integer('max_attempts').notNull().default(5),
    lastErrorCode: text('last_error_code'),
    nextAttemptAt: timestamp('next_attempt_at', { withTimezone: true }).notNull().defaultNow(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    dispatchedAt: timestamp('dispatched_at', { withTimezone: true }),
  },
  (table) => [
    unique('outbox_events_tenant_type_key_uq').on(
      table.tenantId,
      table.jobType,
      table.idempotencyKey,
    ),
    check(
      'outbox_events_status_chk',
      sql`${table.status} IN ('pending', 'dispatched', 'dead_letter')`,
    ),
    check(
      'outbox_events_attempts_chk',
      sql`${table.attempts} >= 0 AND ${table.maxAttempts} >= 1 AND ${table.maxAttempts} <= 50`,
    ),
    check(
      'outbox_events_trace_id_chk',
      sql`${table.traceId} IS NULL OR ${table.traceId} ~ '^[a-f0-9]{32}$'`,
    ),
    index('outbox_events_pending_idx').on(table.tenantId, table.status, table.nextAttemptAt),
  ],
);
