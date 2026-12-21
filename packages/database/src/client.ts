import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import pg from 'pg';
import { schema } from './schema/index.js';

const { Pool } = pg;

export interface CreateDbPoolOptions {
  readonly connectionString: string;
  readonly max?: number | undefined;
  readonly idleTimeoutMillis?: number | undefined;
  readonly connectionTimeoutMillis?: number | undefined;
}

export type VajraDatabase = NodePgDatabase<typeof schema>;

export function createDbPool(options: CreateDbPoolOptions): pg.Pool {
  if (options.connectionString.trim().length === 0) {
    throw new Error('Database connectionString must be a non-empty string.');
  }

  return new Pool({
    connectionString: options.connectionString,
    max: options.max ?? 10,
    idleTimeoutMillis: options.idleTimeoutMillis ?? 30_000,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5_000,
  });
}

export function createDbClient(pool: pg.Pool): VajraDatabase {
  return drizzle(pool, { schema });
}
