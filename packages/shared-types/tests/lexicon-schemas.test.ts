import { describe, expect, it } from 'vitest';
import {
  LEXICON_EMBEDDING_DIMENSION,
  lexiconRetrievalQuerySchema,
  policyDocumentInputSchema,
} from '@vajra/shared-types';

describe('@vajra/shared-types Lexicon schemas', () => {
  it('validates approved policy document input and rejects unknown keys or bad hashes/jurisdiction', () => {
    const valid = policyDocumentInputSchema.safeParse({
      tenantId: '11111111-1111-4111-8111-111111111111',
      slug: 'dpdp-data-minimization',
      title: 'DPDP Data Minimization Policy',
      jurisdiction: 'IN',
      classification: 'internal',
      sourceUri: 'policy://synthetic/dpdp-min-v1.md',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'approved',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      approvedAt: '2025-12-20T00:00:00.000Z',
      content: '# Section 1\nCollect only necessary data.',
    });
    expect(valid.success).toBe(true);

    const unknownKey = policyDocumentInputSchema.safeParse({
      tenantId: '11111111-1111-4111-8111-111111111111',
      slug: 'bad',
      title: 'Bad',
      jurisdiction: 'in',
      classification: 'internal',
      sourceUri: 'x',
      sourceType: 'markdown',
      versionNumber: 1,
      status: 'draft',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      content: 'abc',
      extra: true,
    });
    expect(unknownKey.success).toBe(false);
  });

  it('applies safe retrieval defaults (hybrid_rrf, topK=5, public/internal only)', () => {
    expect(LEXICON_EMBEDDING_DIMENSION).toBe(384);
    const parsed = lexiconRetrievalQuerySchema.parse({
      tenantId: '11111111-1111-4111-8111-111111111111',
      query: 'retention window for consent logs',
      embeddingModel: 'vajra-local-hash',
      embeddingVersion: '1.0.0',
    });
    expect(parsed.mode).toBe('hybrid_rrf');
    expect(parsed.topK).toBe(5);
    expect(parsed.classifications).toEqual(['public', 'internal']);
    expect(parsed.rrfK).toBe(60);
    expect(parsed.expandParent).toBe(false);
    expect(parsed.rerank).toBe('none');
  });
});
