import crypto from 'node:crypto';
import * as fc from 'fast-check';
import type pg from 'pg';
import { describe, expect, it, vi } from 'vitest';
import {
  deriveDataPrincipalRef,
  MissingTenantContextError,
  withClearedTenantTransaction,
  withTenantTransaction,
} from '@vajra/database';

function createFakePool() {
  const queries: Array<{ text: string; values?: readonly unknown[] | undefined }> = [];
  const listeners = new Map<string, Array<(...args: unknown[]) => void>>();
  const release = vi.fn();
  const query = vi.fn((text: string, values?: readonly unknown[]) => {
    queries.push({ text, values });
    return Promise.resolve({ rows: [] });
  });
  const on = vi.fn((event: string, listener: (...args: unknown[]) => void) => {
    const existing = listeners.get(event) ?? [];
    existing.push(listener);
    listeners.set(event, existing);
  });
  const removeListener = vi.fn((event: string, listener: (...args: unknown[]) => void) => {
    const existing = listeners.get(event) ?? [];
    listeners.set(
      event,
      existing.filter((fn) => fn !== listener),
    );
  });
  const emit = (event: string, ...args: unknown[]): void => {
    for (const fn of listeners.get(event) ?? []) {
      fn(...args);
    }
  };
  const connect = vi.fn(() =>
    Promise.resolve({ query, release, on, removeListener } as unknown as pg.PoolClient),
  );
  const pool = { connect } as unknown as pg.Pool;
  return { pool, connect, query, release, queries, on, removeListener, emit };
}

describe('@vajra/database tenant context helpers', () => {
  it('rejects missing or non-UUID tenant IDs before borrowing a pool connection', async () => {
    const fake = createFakePool();
    await expect(
      withTenantTransaction(fake.pool, '', () => Promise.resolve(1)),
    ).rejects.toBeInstanceOf(MissingTenantContextError);
    await expect(
      withTenantTransaction(fake.pool, 'not-a-uuid', () => Promise.resolve(1)),
    ).rejects.toBeInstanceOf(MissingTenantContextError);
    expect(fake.connect).not.toHaveBeenCalled();
  });

  it('always binds tenant context using transaction-local set_config(..., true) and commits', async () => {
    const tenantId = '11111111-1111-4111-8111-111111111111';
    const fake = createFakePool();

    const value = await withTenantTransaction(fake.pool, tenantId, async (ctx) => {
      await ctx.client.query('SELECT 1');
      return ctx.tenantId;
    });

    expect(value).toBe(tenantId);
    expect(fake.queries.map((entry) => entry.text)).toEqual([
      'BEGIN',
      "SELECT set_config('app.tenant_id', $1, true)",
      'SELECT 1',
      'COMMIT',
    ]);
    expect(fake.queries[1]?.values).toEqual([tenantId]);
    expect(fake.release).toHaveBeenCalledWith(false);
  });

  it('rolls back on callback error and destroys the connection if rollback fails', async () => {
    const tenantId = '22222222-2222-4222-8222-222222222222';
    const fake = createFakePool();

    await expect(
      withTenantTransaction(fake.pool, tenantId, () => Promise.reject(new Error('boom'))),
    ).rejects.toThrow('boom');
    expect(fake.queries.map((entry) => entry.text)).toEqual([
      'BEGIN',
      "SELECT set_config('app.tenant_id', $1, true)",
      'ROLLBACK',
    ]);
    expect(fake.release).toHaveBeenCalledWith(false);

    const poisoned = createFakePool();
    poisoned.query.mockImplementation((text: string) => {
      if (text === 'ROLLBACK') {
        return Promise.reject(new Error('rollback_failed'));
      }
      return Promise.resolve({ rows: [] });
    });

    await expect(
      withTenantTransaction(poisoned.pool, tenantId, () => Promise.reject(new Error('inner'))),
    ).rejects.toThrow('inner');
    expect(poisoned.release).toHaveBeenCalledWith(true);
  });

  it('explicitly clears app.tenant_id transaction-locally in withClearedTenantTransaction', async () => {
    const fake = createFakePool();
    await withClearedTenantTransaction(fake.pool, async (ctx) => {
      await ctx.client.query('SELECT 1');
    });
    expect(fake.queries.map((entry) => entry.text)).toEqual([
      'BEGIN',
      "SELECT set_config('app.tenant_id', '', true)",
      'SELECT 1',
      'COMMIT',
    ]);
    expect(fake.removeListener).toHaveBeenCalledTimes(1);
    expect(fake.release).toHaveBeenCalledWith(false);
  });

  it('handles checked-out client error events without crashing and destroys the connection', async () => {
    const tenantId = '33333333-3333-4333-8333-333333333333';
    const fake = createFakePool();

    await withTenantTransaction(fake.pool, tenantId, async (ctx) => {
      fake.emit('error', new Error('connection reset by peer'));
      await ctx.client.query('SELECT 1');
    });

    expect(fake.on).toHaveBeenCalledWith('error', expect.any(Function));
    expect(fake.removeListener).toHaveBeenCalledWith('error', expect.any(Function));
    expect(fake.release).toHaveBeenCalledWith(true);
  });

  it('property: every call with a valid UUID runs set_config(..., true) before user work', async () => {
    await fc.assert(
      fc.property(fc.uuid({ version: 4 }), async (tenantId) => {
        const fake = createFakePool();
        await withTenantTransaction(fake.pool, tenantId, async (ctx) => {
          await ctx.client.query('SELECT 1');
        });
        expect(fake.queries[0]?.text).toBe('BEGIN');
        expect(fake.queries[1]?.text).toBe("SELECT set_config('app.tenant_id', $1, true)");
        expect(fake.queries[1]?.values).toEqual([tenantId]);
        expect(fake.queries[3]?.text).toBe('COMMIT');
      }),
    );
  });

  it('derives deterministic tenant-scoped keyed pseudonyms and rejects short secrets', () => {
    const secret = crypto.randomBytes(32);
    const tenantA = '11111111-1111-4111-8111-111111111111';
    const tenantB = '22222222-2222-4222-8222-222222222222';
    const refA1 = deriveDataPrincipalRef(tenantA, 'cust_001', secret);
    const refA2 = deriveDataPrincipalRef(tenantA, 'cust_001', secret);
    const refB = deriveDataPrincipalRef(tenantB, 'cust_001', secret);

    expect(refA1).toMatch(/^dp_v1_[a-f0-9]{64}$/);
    expect(refA1).toBe(refA2);
    expect(refA1).not.toBe(refB);
    expect(refA1).not.toContain('cust_001');
    expect(() => deriveDataPrincipalRef(tenantA, 'cust_001', Buffer.alloc(16))).toThrow(/32 bytes/);
  });
});
