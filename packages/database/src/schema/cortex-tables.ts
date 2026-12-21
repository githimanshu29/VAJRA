import { sql } from 'drizzle-orm';
import { check, foreignKey, index, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import { processingRequests, tenants } from './tables.js';

export const cortexThreads = pgTable(
  'cortex_threads',
  {
    // Opaque LangGraph thread_id UUID — never predictable or derived from user input.
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    requestId: uuid('request_id').notNull(),
    status: text('status').notNull().default('active'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    check(
      'cortex_threads_status_chk',
      sql`${table.status} IN ('active', 'interrupted', 'completed', 'failed', 'expired')`,
    ),
    foreignKey({
      name: 'cortex_threads_tenant_request_fk',
      columns: [table.tenantId, table.requestId],
      foreignColumns: [processingRequests.tenantId, processingRequests.id],
    }).onDelete('restrict'),
    index('cortex_threads_tenant_request_idx').on(table.tenantId, table.requestId),
    index('cortex_threads_tenant_expires_idx')
      .on(table.tenantId, table.expiresAt)
      .where(sql`${table.status} <> 'expired'`),
  ],
);
