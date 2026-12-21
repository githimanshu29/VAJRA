import type { PiiEntityType } from '@vajra/shared-types';
import type { EncryptedEnvelope } from './crypto.js';

export interface EncryptedTokenMapping {
  readonly tenantId: string;
  readonly requestId: string;
  readonly token: string;
  readonly entityType: PiiEntityType;
  readonly envelope: EncryptedEnvelope;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export interface TokenMappingStore {
  store(record: EncryptedTokenMapping): Promise<void>;
  findByToken(
    tenantId: string,
    requestId: string,
    token: string,
  ): Promise<EncryptedTokenMapping | null>;
  deleteByRequest(tenantId: string, requestId: string): Promise<number>;
  deleteExpired(now: Date): Promise<number>;
}

export interface InMemoryTokenMappingStoreOptions {
  readonly maxEntries?: number | undefined;
}

function compositeKey(tenantId: string, requestId: string, token: string): string {
  return `${tenantId}\0${requestId}\0${token}`;
}

/**
 * Bounded in-memory encrypted mapping store for dev/tests.
 * Stores ciphertext envelopes only — never plaintext PII values.
 */
export function createInMemoryTokenMappingStore(
  options: InMemoryTokenMappingStoreOptions = {},
): TokenMappingStore {
  const maxEntries = options.maxEntries ?? 10_000;
  const entries = new Map<string, EncryptedTokenMapping>();

  return {
    store(record: EncryptedTokenMapping): Promise<void> {
      if (entries.size >= maxEntries) {
        return Promise.reject(new Error('Token mapping store capacity reached.'));
      }
      const key = compositeKey(record.tenantId, record.requestId, record.token);
      entries.set(key, structuredClone(record));
      return Promise.resolve();
    },

    findByToken(
      tenantId: string,
      requestId: string,
      token: string,
    ): Promise<EncryptedTokenMapping | null> {
      const record = entries.get(compositeKey(tenantId, requestId, token));
      return Promise.resolve(record !== undefined ? structuredClone(record) : null);
    },

    deleteByRequest(tenantId: string, requestId: string): Promise<number> {
      const prefix = `${tenantId}\0${requestId}\0`;
      let deleted = 0;
      for (const key of entries.keys()) {
        if (key.startsWith(prefix)) {
          entries.delete(key);
          deleted += 1;
        }
      }
      return Promise.resolve(deleted);
    },

    deleteExpired(now: Date): Promise<number> {
      let deleted = 0;
      for (const [key, record] of entries.entries()) {
        if (record.expiresAt.getTime() <= now.getTime()) {
          entries.delete(key);
          deleted += 1;
        }
      }
      return Promise.resolve(deleted);
    },
  };
}
