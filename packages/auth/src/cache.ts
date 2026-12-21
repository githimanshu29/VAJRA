import crypto from 'node:crypto';
import type { VerifiedAuthContext } from './types.js';

export interface VerifiedKeyCacheEntry {
  readonly context: VerifiedAuthContext;
  readonly keyPrefix: string;
  readonly expiresAtMs: number;
}

export interface VerifiedKeyCache {
  get(keyPrefix: string, keySecret: string, nowMs?: number): VerifiedAuthContext | null;
  set(keyPrefix: string, keySecret: string, context: VerifiedAuthContext, nowMs?: number): void;
  invalidateByPrefix(keyPrefix: string): void;
  invalidateByKeyId(apiKeyId: string): void;
  clear(): void;
}

export interface CreateVerifiedKeyCacheOptions {
  /** Entry lifetime in milliseconds. 0 disables caching (instant revocation). */
  readonly ttlMs: number;
  readonly maxEntries?: number | undefined;
}

function deriveCacheKey(keyPrefix: string, keySecret: string): string {
  return crypto.createHash('sha256').update(`${keyPrefix}:${keySecret}`, 'utf8').digest('hex');
}

/**
 * Bounded opt-in TTL cache storing verified identity contexts keyed by
 * SHA-256(prefix:secret) so neither plaintext API keys nor Argon2id hashes are retained.
 *
 * Trade-off: enabling ttlMs > 0 avoids repeating Argon2id CPU work per request,
 * at the cost of delaying revocation/suspension by up to ttlMs on this instance.
 */
export function createVerifiedKeyCache(options: CreateVerifiedKeyCacheOptions): VerifiedKeyCache {
  const ttlMs = options.ttlMs;
  const maxEntries = options.maxEntries ?? 10_000;
  const entries = new Map<string, VerifiedKeyCacheEntry>();

  function evictExpired(nowMs: number): void {
    for (const [key, entry] of entries.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        entries.delete(key);
      }
    }
  }

  return {
    get(keyPrefix: string, keySecret: string, nowMs = Date.now()): VerifiedAuthContext | null {
      if (ttlMs <= 0) {
        return null;
      }
      const cacheKey = deriveCacheKey(keyPrefix, keySecret);
      const entry = entries.get(cacheKey);
      if (entry === undefined) {
        return null;
      }
      if (entry.expiresAtMs <= nowMs) {
        entries.delete(cacheKey);
        return null;
      }
      return {
        ...entry.context,
        scopes: [...entry.context.scopes],
        allowedPurposes: [...entry.context.allowedPurposes],
      };
    },

    set(
      keyPrefix: string,
      keySecret: string,
      context: VerifiedAuthContext,
      nowMs = Date.now(),
    ): void {
      if (ttlMs <= 0) {
        return;
      }
      evictExpired(nowMs);
      if (entries.size >= maxEntries) {
        return;
      }
      const cacheKey = deriveCacheKey(keyPrefix, keySecret);
      entries.set(cacheKey, {
        context: {
          ...context,
          scopes: [...context.scopes],
          allowedPurposes: [...context.allowedPurposes],
        },
        keyPrefix,
        expiresAtMs: nowMs + ttlMs,
      });
    },

    invalidateByPrefix(keyPrefix: string): void {
      for (const [key, entry] of entries.entries()) {
        if (entry.keyPrefix === keyPrefix) {
          entries.delete(key);
        }
      }
    },

    invalidateByKeyId(apiKeyId: string): void {
      for (const [key, entry] of entries.entries()) {
        if (entry.context.apiKeyId === apiKeyId) {
          entries.delete(key);
        }
      }
    },

    clear(): void {
      entries.clear();
    },
  };
}
