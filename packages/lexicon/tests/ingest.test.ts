import { describe, expect, it } from 'vitest';
import {
  createLocalHashEmbeddingProvider,
  InvalidPolicyLifecycleError,
  PolicyPiiDetectedError,
  preparePolicyIngestion,
} from '@vajra/lexicon';

const TENANT_ID = '11111111-1111-4111-8111-111111111111';

function basePolicy(overrides: Record<string, unknown> = {}) {
  return {
    tenantId: TENANT_ID,
    slug: 'retention-policy',
    title: 'Data Retention Policy',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/retention-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    content: '# Retention\nKeep consent records strictly for the stated purpose.',
    ...overrides,
  };
}

describe('@vajra/lexicon preparePolicyIngestion', () => {
  it('prepares valid approved policy documents cleanly with deterministic hashes and embeddings', async () => {
    const provider = createLocalHashEmbeddingProvider();
    const prepared = await preparePolicyIngestion(basePolicy(), { embeddingProvider: provider });

    expect(prepared.document.sourceHash).toMatch(/^[a-f0-9]{64}$/);
    expect(prepared.version.contentHash).toBe(prepared.document.sourceHash);
    expect(prepared.chunks.length).toBe(1);
    expect(prepared.embeddings.length).toBe(1);
  });

  it('refuses ingestion when actionable PII appears in policy text without echoing raw values', async () => {
    const provider = createLocalHashEmbeddingProvider();
    const synthPan = 'ABCPZ1234K';
    let caught: unknown;
    try {
      await preparePolicyIngestion(
        basePolicy({ content: `# Mistake\nCustomer submitted PAN ${synthPan}.` }),
        { embeddingProvider: provider },
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(PolicyPiiDetectedError);
    if (caught instanceof PolicyPiiDetectedError) {
      expect(caught.entityTypes).toEqual(['IN_PAN']);
      expect(caught.findingCount).toBe(1);
      expect(caught.message).not.toContain(synthPan);
    }
  });

  it('rejects approved policy without approvedAt and invalid effective windows', async () => {
    const provider = createLocalHashEmbeddingProvider();
    await expect(
      preparePolicyIngestion(basePolicy({ approvedAt: undefined }), {
        embeddingProvider: provider,
      }),
    ).rejects.toBeInstanceOf(InvalidPolicyLifecycleError);

    await expect(
      preparePolicyIngestion(
        basePolicy({
          effectiveFrom: '2026-06-01T00:00:00.000Z',
          effectiveUntil: '2026-01-01T00:00:00.000Z',
        }),
        { embeddingProvider: provider },
      ),
    ).rejects.toBeInstanceOf(InvalidPolicyLifecycleError);
  });
});
