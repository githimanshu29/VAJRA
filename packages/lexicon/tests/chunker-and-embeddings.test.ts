import { describe, expect, it } from 'vitest';
import {
  chunkPolicyDocument,
  createLocalHashEmbeddingProvider,
  formatPgVector,
  InvalidEmbeddingError,
  normalizePolicyText,
  validateEmbeddingVector,
} from '@vajra/lexicon';
import { LEXICON_EMBEDDING_DIMENSION } from '@vajra/shared-types';

describe('@vajra/lexicon chunker and embeddings', () => {
  it('chunks markdown sections into parent-child hierarchy with exact UTF-16 slice fidelity', () => {
    const raw = [
      '# Data Governance Policy',
      'Introductory governance scope for internal services.',
      '',
      '## Retention',
      'Line one of retention obligations explaining minimum necessary storage windows. '.repeat(10),
      '',
      '### Audit Logs',
      'Audit metadata must exclude raw prompts.',
    ].join('\n');

    const normalized = normalizePolicyText(raw);
    const chunks = chunkPolicyDocument(normalized, {
      sourceType: 'markdown',
      maxChildChars: 240,
      childOverlapChars: 40,
    });

    expect(chunks.length).toBeGreaterThan(3);
    for (const chunk of chunks) {
      expect(normalized.slice(chunk.startOffset, chunk.endOffset)).toBe(chunk.content);
      expect(chunk.tokenCount).toBeGreaterThan(0);
      if (chunk.parentChunkIndex !== null) {
        expect(chunk.parentChunkIndex).toBeLessThan(chunk.chunkIndex);
      }
    }

    const retentionChildren = chunks.filter(
      (c) => c.sectionPath === 'Data Governance Policy > Retention' && c.parentChunkIndex !== null,
    );
    expect(retentionChildren.length).toBeGreaterThanOrEqual(2);
    expect(
      chunks.some((c) => c.sectionPath === 'Data Governance Policy > Retention > Audit Logs'),
    ).toBe(true);
  });

  it('produces deterministic normalized 384-dim embeddings with higher similarity for related text', async () => {
    const provider = createLocalHashEmbeddingProvider();
    expect(provider.metadata.embeddingDimension).toBe(LEXICON_EMBEDDING_DIMENSION);

    const [a1, a2, b, empty] = await provider.embed([
      'consent withdrawal deletion retention period',
      'retention period for consent withdrawal and deletion',
      'kubernetes autoscaler cpu limits ingress controller',
      '   ',
    ]);
    if (a1 === undefined || a2 === undefined || b === undefined || empty === undefined) {
      throw new Error('Expected 4 vectors.');
    }

    const dot = (u: readonly number[], v: readonly number[]) =>
      u.reduce((sum, val, idx) => sum + val * (v[idx] ?? 0), 0);

    expect(dot(a1, a1)).toBeCloseTo(1, 6);
    expect(dot(empty, empty)).toBeCloseTo(1, 6);
    expect(dot(a1, a2)).toBeGreaterThan(dot(a1, b));
    expect(formatPgVector(a1).startsWith('[')).toBe(true);
    expect(() => {
      validateEmbeddingVector([1, 2, 3]);
    }).toThrow(InvalidEmbeddingError);
    expect(() => {
      validateEmbeddingVector([Number.NaN, ...new Array<number>(383).fill(0)]);
    }).toThrow(InvalidEmbeddingError);
  });
});
