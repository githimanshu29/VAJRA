import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  index,
  integer,
  pgTable,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';
import { actorTypeEnum } from './enums.js';
import { applications, processingRequests, securityDecisions, tenants } from './tables.js';

export const approvalGrants = pgTable(
  'approval_grants',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    applicationId: uuid('application_id').notNull(),
    requestId: uuid('request_id').notNull(),
    decisionId: uuid('decision_id').notNull(),
    payloadDigest: text('payload_digest').notNull(),
    digestVersion: text('digest_version').notNull().default('sha256-canon-v1'),
    policyVersion: text('policy_version').notNull(),
    decisionVersion: integer('decision_version').notNull().default(1),
    approvedRuleIds: text('approved_rule_ids')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    approverId: uuid('approver_id').notNull(),
    approverActorType: actorTypeEnum('approver_actor_type').notNull(),
    nonceHash: text('nonce_hash').notNull(),
    state: text('state').notNull().default('issued'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    consumedAt: timestamp('consumed_at', { withTimezone: true }),
    consumedByRequestId: uuid('consumed_by_request_id'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('approval_grants_tenant_nonce_uq').on(table.tenantId, table.nonceHash),
    check('approval_grants_digest_chk', sql`${table.payloadDigest} ~ '^[a-f0-9]{64}$'`),
    check('approval_grants_nonce_hash_chk', sql`${table.nonceHash} ~ '^[a-f0-9]{64}$'`),
    check(
      'approval_grants_state_chk',
      sql`${table.state} IN ('issued', 'consumed', 'expired', 'revoked')`,
    ),
    check(
      'approval_grants_approver_actor_chk',
      sql`${table.approverActorType} IN ('api_key', 'member')`,
    ),
    foreignKey({
      name: 'approval_grants_tenant_app_fk',
      columns: [table.tenantId, table.applicationId],
      foreignColumns: [applications.tenantId, applications.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'approval_grants_tenant_request_fk',
      columns: [table.tenantId, table.requestId],
      foreignColumns: [processingRequests.tenantId, processingRequests.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'approval_grants_tenant_decision_fk',
      columns: [table.tenantId, table.decisionId],
      foreignColumns: [securityDecisions.tenantId, securityDecisions.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'approval_grants_tenant_consumed_req_fk',
      columns: [table.tenantId, table.consumedByRequestId],
      foreignColumns: [processingRequests.tenantId, processingRequests.id],
    }).onDelete('restrict'),
    index('approval_grants_tenant_request_idx').on(table.tenantId, table.requestId),
    index('approval_grants_tenant_expires_idx')
      .on(table.tenantId, table.expiresAt)
      .where(sql`${table.state} = 'issued'`),
  ],
);
