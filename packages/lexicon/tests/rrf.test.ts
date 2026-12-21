import { describe, expect, it } from 'vitest';
import { computeRrfScores, rerankByLexicalOverlap, verifyCitations } from '@vajra/lexicon';
import type { RetrievedPassage } from '@vajra/shared-types';

const HASH_A = 'a'.repeat(64);
const CHUNK_1 = '11111111-1111-4111-8111-111111111111';
const CHUNK_2 = '22222222-2222-4222-8222-222222222222';
const VER_1 = '33333333-3333-4333-8333-333333333333';
const DOC_1 = '44444444-4444-4444-8444-444444444444';

function makePassage(overrides: Partial<RetrievedPassage> = {}): RetrievedPassage {
  return {
    chunkId: CHUNK_1,
    parentChunkId: null,
    documentId: DOC_1,
    documentSlug: 'retention',
    versionId: VER_1,
    versionNumber: 2,
    title: 'Retention Policy',
    sourceUri: 'policy://retention-v2',
    sourceHash: HASH_A,
    jurisdiction: 'IN',
    classification: 'internal',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    effectiveUntil: null,
    chunkIndex: 0,
    sectionPath: 'Retention',
    content: 'Delete consent logs after purpose fulfillment unless audit law requires retention.',
    parentContent: 'Full section context mentioning withdrawal revocation deadlines.',
    score: 0.03,
    sparseRank: 1,
    denseRank: 1,
    embeddingModel: 'vajra-local-hash',
    embeddingVersion: '1.0.0',
    ...overrides,
  };
}

describe('@vajra/lexicon RRF, rerank, and citation verification', () => {
  it('fuses sparse and dense rankings using Reciprocal Rank Fusion and rewards overlap', () => {
    const fused = computeRrfScores([CHUNK_2, CHUNK_1], [CHUNK_1, 'other'], { rrfK: 60 });
    expect(fused[0]?.chunkId).toBe(CHUNK_1);
    expect(fused[0]?.sparseRank).toBe(2);
    expect(fused[0]?.denseRank).toBe(1);
    expect(fused[0]?.score).toBeCloseTo(1 / 62 + 1 / 61, 10);
  });

  it('promotes passages matching more query terms under lexical_overlap rerank arm', () => {
    const p1 = makePassage({
      chunkId: CHUNK_1,
      score: 0.03,
      content: 'General security note on passwords.',
    });
    const p2 = makePassage({
      chunkId: CHUNK_2,
      score: 0.025,
      content: 'Consent withdrawal deletion deadline policy.',
    });
    const reranked = rerankByLexicalOverlap('consent withdrawal deletion', [p1, p2], 2);
    expect(reranked[0]?.chunkId).toBe(CHUNK_2);
  });

  it('verifies exact citations and fails closed on unknown chunk, version/hash mismatch, or hallucinated quotes', () => {
    const passage = makePassage();
    const ok = verifyCitations(
      [
        {
          chunkId: CHUNK_1,
          versionId: VER_1,
          sourceHash: HASH_A,
          quote: 'Delete consent logs after purpose fulfillment',
        },
        {
          chunkId: CHUNK_1,
          versionId: VER_1,
          sourceHash: HASH_A,
          quote: 'withdrawal revocation deadlines',
        },
      ],
      [passage],
    );
    expect(ok).toEqual({ valid: true, verifiedCount: 2, rejectedCount: 0, reasons: [] });

    const hallucinated = 'Fabricated clause allowing unlimited retention forever';
    const bad = verifyCitations(
      [
        { chunkId: CHUNK_2, versionId: VER_1, sourceHash: HASH_A, quote: 'anything' },
        {
          chunkId: CHUNK_1,
          versionId: '55555555-5555-4555-8555-555555555555',
          sourceHash: HASH_A,
          quote: 'Delete consent logs',
        },
        { chunkId: CHUNK_1, versionId: VER_1, sourceHash: 'b'.repeat(64), quote: 'Delete consent' },
        { chunkId: CHUNK_1, versionId: VER_1, sourceHash: HASH_A, quote: hallucinated },
      ],
      [passage],
    );
    expect(bad.valid).toBe(false);
    expect(bad.verifiedCount).toBe(0);
    expect(bad.rejectedCount).toBe(4);
    expect(JSON.stringify(bad.reasons)).not.toContain(hallucinated);
  });
});
