import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import pg from 'pg';
import { schema } from './schema/index.js';

const { Pool } = pg;

export interface CreateDbPoolOptions {
  readonly connectionString: string;
  readonly max?: number | undefined;
  readonly idleTimeoutMillis?: number | undefined;
  readonly connectionTimeoutMillis?: number | undefined;
  readonly onIdleError?: ((err: Error) => void) | undefined;
}

export type VajraDatabase = NodePgDatabase<typeof schema>;

export function createDbPool(options: CreateDbPoolOptions): pg.Pool {
  if (options.connectionString.trim().length === 0) {
    throw new Error('Database connectionString must be a non-empty string.');
  }

  const pool = new Pool({
    connectionString: options.connectionString,
    max: options.max ?? 10,
    idleTimeoutMillis: options.idleTimeoutMillis ?? 30_000,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5_000,
  });

  // Prevent idle-client socket resets (e.g. Neon suspend, DB failover, Toxiproxy reset_peer)
  // from terminating the process via Node's unhandled EventEmitter 'error' event.
  pool.on('error', (err) => {
    options.onIdleError?.(err);
  });

  return pool;
}

export function createDbClient(pool: pg.Pool): VajraDatabase {
  return drizzle(pool, { schema });
}
