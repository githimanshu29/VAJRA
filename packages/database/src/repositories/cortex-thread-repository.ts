import { and, eq, lt, ne } from 'drizzle-orm';
import type pg from 'pg';
import { cortexThreads } from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

export type CortexThreadStatus = 'active' | 'interrupted' | 'completed' | 'failed' | 'expired';

export interface CortexThreadRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly requestId: string;
  readonly status: CortexThreadStatus;
  readonly expiresAt: Date;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface RegisterCortexThreadInput {
  readonly tenantId: string;
  readonly requestId: string;
  readonly threadId: string;
  readonly expiresAt: Date;
}

export interface CortexThreadRepository {
  registerThread(input: RegisterCortexThreadInput): Promise<CortexThreadRecord>;
  getOwnedThread(tenantId: string, threadId: string): Promise<CortexThreadRecord | null>;
  updateThreadStatus(
    tenantId: string,
    threadId: string,
    status: CortexThreadStatus,
  ): Promise<boolean>;
  listExpiredThreadIds(tenantId: string, now?: Date): Promise<readonly string[]>;
}

function toRecord(row: typeof cortexThreads.$inferSelect): CortexThreadRecord {
  return {
    id: row.id,
    tenantId: row.tenantId,
    requestId: row.requestId,
    status: row.status as CortexThreadStatus,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

/**
 * Tenant-isolated registry repository binding opaque LangGraph thread UUIDs to
 * `(tenant_id, request_id)` under FORCE RLS. Must always be checked before reading
 * or resuming any checkpoint from `langgraph_checkpoint`.
 */
export function createPostgresCortexThreadRepository(pool: pg.Pool): CortexThreadRepository {
  return {
    async registerThread(input: RegisterCortexThreadInput): Promise<CortexThreadRecord> {
      return withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const [inserted] = await db
          .insert(cortexThreads)
          .values({
            id: input.threadId,
            tenantId: input.tenantId,
            requestId: input.requestId,
            status: 'active',
            expiresAt: input.expiresAt,
          })
          .returning();
        if (inserted === undefined) {
          throw new Error('Failed to register Cortex thread.');
        }
        return toRecord(inserted);
      });
    },

    async getOwnedThread(tenantId: string, threadId: string): Promise<CortexThreadRecord | null> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const [row] = await db
          .select()
          .from(cortexThreads)
          .where(and(eq(cortexThreads.tenantId, tenantId), eq(cortexThreads.id, threadId)))
          .limit(1);
        return row === undefined ? null : toRecord(row);
      });
    },

    async updateThreadStatus(
      tenantId: string,
      threadId: string,
      status: CortexThreadStatus,
    ): Promise<boolean> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const updated = await db
          .update(cortexThreads)
          .set({ status, updatedAt: new Date() })
          .where(and(eq(cortexThreads.tenantId, tenantId), eq(cortexThreads.id, threadId)))
          .returning({ id: cortexThreads.id });
        return updated.length === 1;
      });
    },

    async listExpiredThreadIds(tenantId: string, now = new Date()): Promise<readonly string[]> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select({ id: cortexThreads.id })
          .from(cortexThreads)
          .where(
            and(
              eq(cortexThreads.tenantId, tenantId),
              lt(cortexThreads.expiresAt, now),
              ne(cortexThreads.status, 'expired'),
            ),
          );
        return rows.map((row) => row.id);
      });
    },
  };
}
