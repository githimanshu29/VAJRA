import crypto from 'node:crypto';

export const DEFAULT_HMAC_MAX_SKEW_SECONDS = 300;
const TIMESTAMP_PATTERN = /^\d{1,12}$/;
const NONCE_PATTERN = /^[A-Za-z0-9._-]{16,128}$/;
const SIGNATURE_HEX_PATTERN = /^[a-f0-9]{64}$/;
const SIGNATURE_PREFIX = 'sha256=';

export interface NonceStore {
  /**
   * Returns true if `nonce` was unused for `scopeKey` and atomically reserves it
   * for `ttlSeconds`; returns false if already seen within the active window.
   */
  claimOnce(scopeKey: string, nonce: string, ttlSeconds: number): Promise<boolean> | boolean;
}

export interface CreateInMemoryNonceStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly nowMs?: (() => number) | undefined;
}

/**
 * Bounded in-memory nonce store for single-instance/dev/test replay protection.
 * Multi-instance production deployments should use a shared store (PostgreSQL/Redis).
 */
export function createInMemoryNonceStore(
  options: CreateInMemoryNonceStoreOptions = {},
): NonceStore {
  const maxEntries = options.maxEntries ?? 10_000;
  const nowMs = options.nowMs ?? (() => Date.now());
  const seen = new Map<string, number>();

  function evictExpired(currentTime: number): void {
    for (const [key, expiresAt] of seen.entries()) {
      if (expiresAt <= currentTime) {
        seen.delete(key);
      }
    }
  }

  return {
    claimOnce(scopeKey: string, nonce: string, ttlSeconds: number): boolean {
      const currentTime = nowMs();
      evictExpired(currentTime);

      const compositeKey = `${scopeKey}:${nonce}`;
      const existingExpiry = seen.get(compositeKey);
      if (existingExpiry !== undefined && existingExpiry > currentTime) {
        return false;
      }

      // Fail closed against unbounded memory growth if the active window is saturated.
      if (seen.size >= maxEntries) {
        return false;
      }

      seen.set(compositeKey, currentTime + ttlSeconds * 1000);
      return true;
    },
  };
}

export interface CanonicalSignatureInput {
  readonly method: string;
  readonly path: string;
  readonly timestampSec: string;
  readonly nonce: string;
  readonly rawBody: Buffer | string;
}

export function buildCanonicalSigningPayload(input: CanonicalSignatureInput): string {
  const bodyHash = crypto.createHash('sha256').update(input.rawBody).digest('hex');
  return [input.method.toUpperCase(), input.path, input.timestampSec, input.nonce, bodyHash].join(
    '\n',
  );
}

export function computeHmacSignature(secret: string, input: CanonicalSignatureInput): string {
  const canonical = buildCanonicalSigningPayload(input);
  return crypto.createHmac('sha256', secret).update(canonical, 'utf8').digest('hex');
}

export interface VerifyHmacRequestInput extends CanonicalSignatureInput {
  readonly scopeKey: string;
  readonly signingSecret: string;
  readonly providedSignature: string | undefined;
  readonly nonceStore: NonceStore;
  readonly maxSkewSeconds?: number | undefined;
  readonly nowSec?: number | undefined;
}

export type HmacVerificationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly reason:
        | 'missing_signature'
        | 'invalid_timestamp'
        | 'timestamp_out_of_range'
        | 'invalid_nonce'
        | 'invalid_signature'
        | 'replayed_nonce';
    };

/**
 * Verifies optional HMAC-SHA256 server-to-server request signatures with timestamp
 * skew checking and nonce replay protection.
 *
 * Nonces are claimed ONLY after signature + timestamp pass so unauthenticated
 * requests cannot poison the replay cache.
 */
export async function verifyHmacRequest(
  input: VerifyHmacRequestInput,
): Promise<HmacVerificationResult> {
  if (input.providedSignature === undefined || input.providedSignature.length === 0) {
    return { ok: false, reason: 'missing_signature' };
  }

  const normalizedSig = input.providedSignature.startsWith(SIGNATURE_PREFIX)
    ? input.providedSignature.slice(SIGNATURE_PREFIX.length)
    : input.providedSignature;

  if (!SIGNATURE_HEX_PATTERN.test(normalizedSig)) {
    return { ok: false, reason: 'invalid_signature' };
  }

  if (!TIMESTAMP_PATTERN.test(input.timestampSec)) {
    return { ok: false, reason: 'invalid_timestamp' };
  }

  const timestampNum = Number(input.timestampSec);
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkewSeconds = input.maxSkewSeconds ?? DEFAULT_HMAC_MAX_SKEW_SECONDS;
  if (!Number.isSafeInteger(timestampNum) || Math.abs(nowSec - timestampNum) > maxSkewSeconds) {
    return { ok: false, reason: 'timestamp_out_of_range' };
  }

  if (!NONCE_PATTERN.test(input.nonce)) {
    return { ok: false, reason: 'invalid_nonce' };
  }

  const expectedHex = computeHmacSignature(input.signingSecret, input);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const providedBuf = Buffer.from(normalizedSig, 'hex');
  if (
    expectedBuf.length !== providedBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, providedBuf)
  ) {
    return { ok: false, reason: 'invalid_signature' };
  }

  const claimed = await input.nonceStore.claimOnce(input.scopeKey, input.nonce, maxSkewSeconds * 2);
  if (!claimed) {
    return { ok: false, reason: 'replayed_nonce' };
  }

  return { ok: true };
}
