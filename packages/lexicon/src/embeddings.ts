import crypto from 'node:crypto';
import {
  authorizeSingleProvider,
  embeddingMetadataSchema,
  LEXICON_EMBEDDING_DIMENSION,
  type EmbeddingMetadata,
  type ProviderPolicy,
} from '@vajra/shared-types';

export interface EmbeddingProvider {
  readonly metadata: EmbeddingMetadata;
  embed(texts: readonly string[]): Promise<number[][]>;
}

/**
 * Wraps an embedding provider with fail-closed tenant/application provider authorization.
 * Blocks unauthorized embedding vendors before any text leaves the process.
 */
export function createAuthorizedEmbeddingProvider(
  inner: EmbeddingProvider,
  policy: ProviderPolicy | null,
): EmbeddingProvider {
  return {
    metadata: inner.metadata,
    embed(texts: readonly string[]): Promise<number[][]> {
      const authz = authorizeSingleProvider(policy, inner.metadata.embeddingModel, 'primary');
      if (!authz.ok) {
        return Promise.reject(authz.error);
      }
      return inner.embed(texts);
    },
  };
}

export class InvalidEmbeddingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidEmbeddingError';
  }
}

export function validateEmbeddingVector(
  vector: readonly number[],
  expectedDimension: number = LEXICON_EMBEDDING_DIMENSION,
): void {
  if (vector.length !== expectedDimension) {
    throw new InvalidEmbeddingError(
      `Expected embedding dimension ${String(expectedDimension)}, received ${String(vector.length)}.`,
    );
  }
  for (const value of vector) {
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      throw new InvalidEmbeddingError('Embedding vector contains non-finite value.');
    }
  }
}

export function formatPgVector(
  vector: readonly number[],
  expectedDimension: number = LEXICON_EMBEDDING_DIMENSION,
): string {
  validateEmbeddingVector(vector, expectedDimension);
  return `[${vector.map((v) => v.toFixed(6)).join(',')}]`;
}

const STOP_WORDS = new Set([
  'a',
  'an',
  'and',
  'are',
  'as',
  'at',
  'be',
  'by',
  'for',
  'from',
  'in',
  'is',
  'it',
  'of',
  'on',
  'or',
  'that',
  'the',
  'to',
  'with',
]);

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .normalize('NFKC')
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim()
    .split(/\s+/)
    .filter((token) => token.length >= 2 && !STOP_WORDS.has(token));
}

function addSignedHashFeature(acc: Float64Array, feature: string, weight: number): void {
  const digest = crypto.createHash('sha256').update(feature, 'utf8').digest();
  const bucket = digest.readUInt32BE(0) % acc.length;
  const sign = (digest[4] ?? 0) % 2 === 0 ? 1 : -1;
  const current = acc[bucket] ?? 0;
  acc[bucket] = current + sign * weight;
}

function hashEmbedSingle(text: string, dimension: number): number[] {
  const acc = new Float64Array(dimension);
  const tokens = tokenize(text);

  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i] ?? '';
    addSignedHashFeature(acc, `w:${token}`, 2.0);
    if (token.length >= 4) {
      for (let j = 0; j <= token.length - 3; j += 1) {
        addSignedHashFeature(acc, `c:${token.slice(j, j + 3)}`, 0.35);
      }
    }
    const next = tokens[i + 1];
    if (next !== undefined) {
      addSignedHashFeature(acc, `b:${token}_${next}`, 1.2);
    }
  }

  let normSq = 0;
  for (let i = 0; i < acc.length; i += 1) {
    const v = acc[i] ?? 0;
    normSq += v * v;
  }

  if (normSq === 0) {
    // Deterministic non-zero unit vector fallback for empty/stopword-only inputs.
    const fallback = new Array<number>(dimension).fill(0);
    fallback[0] = 1;
    return fallback;
  }

  const norm = Math.sqrt(normSq);
  return Array.from(acc, (v) => v / norm);
}

/**
 * Deterministic offline baseline embedding provider using SHA-256 signed feature hashing
 * over word unigrams, bigrams, and character trigrams (384-dim, L2-normalized).
 *
 * NOTE: This captures lexical/morphological overlap ONLY — it does NOT provide neural
 * semantic understanding. Replace with a benchmarked neural adapter implementing
 * `EmbeddingProvider` for production semantic retrieval.
 */
export function createLocalHashEmbeddingProvider(): EmbeddingProvider {
  const metadata = embeddingMetadataSchema.parse({
    embeddingModel: 'vajra-local-hash',
    embeddingVersion: '1.0.0',
    embeddingDimension: LEXICON_EMBEDDING_DIMENSION,
  });

  return {
    metadata,
    embed(texts: readonly string[]): Promise<number[][]> {
      return Promise.resolve(
        texts.map((text) => hashEmbedSingle(text, metadata.embeddingDimension)),
      );
    },
  };
}
