import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';
import { actorTypeEnum } from './enums.js';
import { tenants } from './tables.js';

export const ledgerEvents = pgTable(
  'ledger_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    seqNum: bigint('seq_num', { mode: 'number' }).notNull(),
    occurredAt: timestamp('occurred_at', { withTimezone: true }).notNull(),
    requestId: uuid('request_id'),
    correlationId: text('correlation_id').notNull(),
    traceId: text('trace_id'),
    eventType: text('event_type').notNull(),
    outcome: text('outcome').notNull(),
    actorType: actorTypeEnum('actor_type').notNull(),
    actorId: uuid('actor_id'),
    policyVersion: text('policy_version'),
    detectorVersion: text('detector_version'),
    routerVersion: text('router_version'),
    agentVersion: text('agent_version'),
    prevHash: text('prev_hash').notNull(),
    eventHash: text('event_hash').notNull(),
    signingKeyId: text('signing_key_id'),
    metadata: jsonb('metadata')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
  },
  (table) => [
    unique('ledger_events_tenant_seq_uq').on(table.tenantId, table.seqNum),
    unique('ledger_events_tenant_hash_uq').on(table.tenantId, table.eventHash),
    check('ledger_events_seq_pos_chk', sql`${table.seqNum} >= 1`),
    check('ledger_events_prev_hash_chk', sql`${table.prevHash} ~ '^[a-f0-9]{64}$'`),
    check('ledger_events_event_hash_chk', sql`${table.eventHash} ~ '^[a-f0-9]{64}$'`),
    check(
      'ledger_events_trace_id_chk',
      sql`${table.traceId} IS NULL OR ${table.traceId} ~ '^[a-f0-9]{32}$'`,
    ),
    index('ledger_events_tenant_occurred_idx').on(table.tenantId, table.occurredAt),
  ],
);

export const ledgerAnchors = pgTable(
  'ledger_anchors',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    fromSeq: bigint('from_seq', { mode: 'number' }).notNull(),
    toSeq: bigint('to_seq', { mode: 'number' }).notNull(),
    eventCount: integer('event_count').notNull(),
    merkleRoot: text('merkle_root').notNull(),
    lastEventHash: text('last_event_hash').notNull(),
    signingKeyId: text('signing_key_id').notNull(),
    signature: text('signature').notNull(),
    externalAnchorUri: text('external_anchor_uri').notNull(),
    anchorReceiptHash: text('anchor_receipt_hash').notNull(),
    anchoredAt: timestamp('anchored_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('ledger_anchors_tenant_range_uq').on(table.tenantId, table.fromSeq, table.toSeq),
    check(
      'ledger_anchors_seq_range_chk',
      sql`${table.fromSeq} >= 1 AND ${table.toSeq} >= ${table.fromSeq}`,
    ),
    check(
      'ledger_anchors_count_chk',
      sql`${table.eventCount} >= 1 AND ${table.eventCount} = (${table.toSeq} - ${table.fromSeq} + 1)`,
    ),
    check('ledger_anchors_merkle_root_chk', sql`${table.merkleRoot} ~ '^[a-f0-9]{64}$'`),
    check('ledger_anchors_last_hash_chk', sql`${table.lastEventHash} ~ '^[a-f0-9]{64}$'`),
    check('ledger_anchors_receipt_hash_chk', sql`${table.anchorReceiptHash} ~ '^[a-f0-9]{64}$'`),
    check('ledger_anchors_key_id_chk', sql`length(btrim(${table.signingKeyId})) > 0`),
    index('ledger_anchors_tenant_to_seq_idx').on(table.tenantId, table.toSeq),
  ],
);
