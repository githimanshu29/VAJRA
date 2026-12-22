import { drizzle } from 'drizzle-orm/node-postgres';
import type pg from 'pg';
import { z } from 'zod';
import type { VajraDatabase } from './client.js';
import { schema } from './schema/index.js';

export const tenantIdSchema = z.uuid();

export class MissingTenantContextError extends Error {
  constructor(message = 'A valid UUID tenantId is required before accessing tenant-scoped data.') {
    super(message);
    this.name = 'MissingTenantContextError';
  }
}

export interface TenantTransactionContext {
  readonly db: VajraDatabase;
  readonly client: pg.PoolClient;
  readonly tenantId: string;
}

export interface ClearedTransactionContext {
  readonly db: VajraDatabase;
  readonly client: pg.PoolClient;
}

function assertValidTenantId(tenantId: unknown): string {
  const parsed = tenantIdSchema.safeParse(tenantId);
  if (!parsed.success) {
    throw new MissingTenantContextError();
  }
  return parsed.data;
}

/**
 * Executes a callback inside a PostgreSQL transaction bound to `tenantId` using
 * transaction-local `set_config('app.tenant_id', $1, true)`.
 *
 * Because `is_local = true`, PostgreSQL automatically clears the setting on COMMIT
 * or ROLLBACK so tenant context can never leak across pooled connection reuse.
 */
export async function withTenantTransaction<T>(
  pool: pg.Pool,
  tenantId: string,
  fn: (ctx: TenantTransactionContext) => Promise<T>,
): Promise<T> {
  const validTenantId = assertValidTenantId(tenantId);
  const client = await pool.connect();
  let destroyConnection = false;
  // Prevent socket resets (e.g. DB failover / Toxiproxy reset_peer) on a checked-out
  // client from crashing the process via Node's unhandled EventEmitter 'error' event.
  const onClientError = (): void => {
    destroyConnection = true;
  };
  client.on('error', onClientError);

  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [validTenantId]);
    const db = drizzle(client, { schema });
    const result = await fn({ db, client, tenantId: validTenantId });
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Never return a connection with uncertain transaction state to the pool.
      destroyConnection = true;
    }
    throw err;
  } finally {
    client.removeListener('error', onClientError);
    client.release(destroyConnection);
  }
}

/**
 * Executes a callback inside a transaction with `app.tenant_id` explicitly cleared
 * to empty string (evaluates to NULL under vajra_current_tenant_id()).
 *
 * Use for narrowly scoped pre-auth key lookup or negative RLS verification tests.
 */
export async function withClearedTenantTransaction<T>(
  pool: pg.Pool,
  fn: (ctx: ClearedTransactionContext) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  let destroyConnection = false;
  const onClientError = (): void => {
    destroyConnection = true;
  };
  client.on('error', onClientError);

  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', '', true)");
    const db = drizzle(client, { schema });
    const result = await fn({ db, client });
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      destroyConnection = true;
    }
    throw err;
  } finally {
    client.removeListener('error', onClientError);
    client.release(destroyConnection);
  }
}
