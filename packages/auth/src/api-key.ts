import crypto from 'node:crypto';
import { hash, verify, type Options } from '@node-rs/argon2';

export const API_KEY_SCHEME = 'vajra';
const API_KEY_FORMAT_PATTERN = /^vajra_([a-f0-9]{16})_([A-Za-z0-9_-]{43})$/;
const BEARER_SCHEME_PATTERN = /^Bearer\s+(.+)$/i;

/**
 * OWASP minimum Argon2id baseline (19 MiB memory, 2 iterations, 1 thread, 32-byte tag).
 * Higher values can be supplied via Argon2idHashOptions if latency budget permits.
 */
export const MIN_ARGON2ID_MEMORY_KIB = 19_456;
export const MIN_ARGON2ID_TIME_COST = 2;
export const MIN_ARGON2ID_PARALLELISM = 1;
export const MIN_ARGON2ID_OUTPUT_LEN = 32;

export interface Argon2idHashOptions {
  readonly memoryCost?: number | undefined;
  readonly timeCost?: number | undefined;
  readonly parallelism?: number | undefined;
  readonly outputLen?: number | undefined;
}

export interface GeneratedApiKey {
  /** Returned once at creation/rotation — never persist or log. */
  readonly plaintextKey: string;
  /** Indexed lookup prefix (16 lowercase hex chars, 64-bit random). */
  readonly keyPrefix: string;
  /** High-entropy secret (43 base64url chars, 256-bit random). */
  readonly keySecret: string;
}

export interface ParsedApiKey {
  readonly keyPrefix: string;
  readonly keySecret: string;
}

export type HeaderExtractionResult =
  | { readonly ok: true; readonly rawKey: string }
  | { readonly ok: false; readonly reason: 'missing_key' | 'conflicting_headers' };

function resolveArgon2idOptions(options: Argon2idHashOptions = {}): Options {
  const memoryCost = options.memoryCost ?? MIN_ARGON2ID_MEMORY_KIB;
  const timeCost = options.timeCost ?? MIN_ARGON2ID_TIME_COST;
  const parallelism = options.parallelism ?? MIN_ARGON2ID_PARALLELISM;
  const outputLen = options.outputLen ?? MIN_ARGON2ID_OUTPUT_LEN;

  if (memoryCost < MIN_ARGON2ID_MEMORY_KIB) {
    throw new Error(`Argon2id memoryCost must be >= ${String(MIN_ARGON2ID_MEMORY_KIB)} KiB.`);
  }
  if (timeCost < MIN_ARGON2ID_TIME_COST) {
    throw new Error(`Argon2id timeCost must be >= ${String(MIN_ARGON2ID_TIME_COST)}.`);
  }
  if (parallelism < MIN_ARGON2ID_PARALLELISM) {
    throw new Error(`Argon2id parallelism must be >= ${String(MIN_ARGON2ID_PARALLELISM)}.`);
  }
  if (outputLen < MIN_ARGON2ID_OUTPUT_LEN) {
    throw new Error(`Argon2id outputLen must be >= ${String(MIN_ARGON2ID_OUTPUT_LEN)} bytes.`);
  }

  // Omit `algorithm` because @node-rs/argon2 declares it as an ambient const enum
  // (incompatible with verbatimModuleSyntax); Argon2id is its documented default and
  // hashApiKeySecret verifies the `$argon2id$` PHC prefix fail-closed at runtime.
  return {
    memoryCost,
    timeCost,
    parallelism,
    outputLen,
  };
}

/**
 * Generates an opaque VAJRA API key with format `vajra_<16-hex-prefix>_<43-char-secret>`.
 */
export function generateApiKey(): GeneratedApiKey {
  const keyPrefix = crypto.randomBytes(8).toString('hex');
  const keySecret = crypto.randomBytes(32).toString('base64url');
  return {
    plaintextKey: `${API_KEY_SCHEME}_${keyPrefix}_${keySecret}`,
    keyPrefix,
    keySecret,
  };
}

/**
 * Strictly validates wire format before performing any DB lookup or Argon2id work.
 */
export function parseApiKey(rawKey: string): ParsedApiKey | null {
  const match = API_KEY_FORMAT_PATTERN.exec(rawKey);
  if (match === null) {
    return null;
  }
  const keyPrefix = match[1];
  const keySecret = match[2];
  if (keyPrefix === undefined || keySecret === undefined) {
    return null;
  }
  return { keyPrefix, keySecret };
}

function readSingleHeader(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  targetName: string,
): string | undefined {
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() !== targetName) {
      continue;
    }
    if (typeof value === 'string') {
      return value.trim();
    }
    if (Array.isArray(value) && value.length === 1 && typeof value[0] === 'string') {
      return value[0].trim();
    }
    return undefined;
  }
  return undefined;
}

/**
 * Extracts an API key from `Authorization: Bearer <key>` or `x-api-key: <key>`.
 * Rejects requests presenting two conflicting API key headers.
 */
export function extractApiKeyFromHeaders(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
): HeaderExtractionResult {
  const authorization = readSingleHeader(headers, 'authorization');
  const xApiKey = readSingleHeader(headers, 'x-api-key');

  let bearerKey: string | undefined;
  if (authorization !== undefined && authorization.length > 0) {
    const match = BEARER_SCHEME_PATTERN.exec(authorization);
    if (match === null) {
      return { ok: false, reason: xApiKey !== undefined ? 'conflicting_headers' : 'missing_key' };
    }
    const candidate = match[1]?.trim();
    bearerKey = candidate !== undefined && candidate.length > 0 ? candidate : undefined;
  }

  const normalizedXApiKey = xApiKey !== undefined && xApiKey.length > 0 ? xApiKey : undefined;

  if (bearerKey !== undefined && normalizedXApiKey !== undefined) {
    if (bearerKey !== normalizedXApiKey) {
      return { ok: false, reason: 'conflicting_headers' };
    }
    return { ok: true, rawKey: bearerKey };
  }

  const resolved = bearerKey ?? normalizedXApiKey;
  if (resolved === undefined) {
    return { ok: false, reason: 'missing_key' };
  }
  return { ok: true, rawKey: resolved };
}

export async function hashApiKeySecret(
  keySecret: string,
  options?: Argon2idHashOptions,
): Promise<string> {
  if (keySecret.length === 0) {
    throw new Error('API key secret must not be empty.');
  }
  const digest = await hash(keySecret, resolveArgon2idOptions(options));
  if (!digest.startsWith('$argon2id$')) {
    throw new Error('Argon2 library did not produce an Argon2id digest.');
  }
  return digest;
}

export async function verifyApiKeySecret(keyHash: string, keySecret: string): Promise<boolean> {
  if (!keyHash.startsWith('$argon2id$') || keySecret.length === 0) {
    return false;
  }
  try {
    return await verify(keyHash, keySecret);
  } catch {
    return false;
  }
}
