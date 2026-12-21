import { z } from 'zod';

/**
 * Fixed embedding dimension for the v1 policy_embeddings vector column.
 * Mixing incompatible model dimensions in a single pgvector column is forbidden.
 */
export const LEXICON_EMBEDDING_DIMENSION = 384;

export const policyVersionStatusSchema = z.enum(['draft', 'approved', 'superseded', 'revoked']);
export type PolicyVersionStatus = z.infer<typeof policyVersionStatusSchema>;

export const policyClassificationSchema = z.enum(['public', 'internal', 'confidential']);
export type PolicyClassification = z.infer<typeof policyClassificationSchema>;

export const retrievalModeSchema = z.enum(['sparse_fts', 'dense_vector', 'hybrid_rrf']);
export type RetrievalMode = z.infer<typeof retrievalModeSchema>;

export const sha256HexSchema = z.string().regex(/^[a-f0-9]{64}$/);

export const embeddingMetadataSchema = z.strictObject({
  embeddingModel: z.string().min(1).max(128),
  embeddingVersion: z.string().min(1).max(64),
  embeddingDimension: z.literal(LEXICON_EMBEDDING_DIMENSION),
});
export type EmbeddingMetadata = z.infer<typeof embeddingMetadataSchema>;

export const policyDocumentInputSchema = z.strictObject({
  tenantId: z.uuid(),
  slug: z
    .string()
    .min(1)
    .max(128)
    .regex(/^[a-z0-9][a-z0-9_-]*$/),
  title: z.string().min(1).max(256),
  jurisdiction: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[A-Z]{2}(?:-[A-Z0-9]{1,8})?$/),
  classification: policyClassificationSchema,
  sourceUri: z.string().min(1).max(512),
  sourceType: z.enum(['markdown', 'plain_text']),
  versionNumber: z.number().int().min(1),
  status: policyVersionStatusSchema,
  effectiveFrom: z.iso.datetime(),
  effectiveUntil: z.iso.datetime().optional(),
  approvedAt: z.iso.datetime().optional(),
  content: z.string().min(1).max(500_000),
});
export type PolicyDocumentInput = z.infer<typeof policyDocumentInputSchema>;

export const lexiconRetrievalQuerySchema = z.strictObject({
  tenantId: z.uuid(),
  query: z.string().min(1).max(2000),
  mode: retrievalModeSchema.default('hybrid_rrf'),
  topK: z.number().int().min(1).max(20).default(5),
  asOf: z.iso.datetime().optional(),
  jurisdiction: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[A-Z]{2}(?:-[A-Z0-9]{1,8})?$/)
    .optional(),
  classifications: z
    .array(policyClassificationSchema)
    .min(1)
    .max(3)
    .default(['public', 'internal']),
  embeddingModel: z.string().min(1).max(128),
  embeddingVersion: z.string().min(1).max(64),
  expandParent: z.boolean().default(false),
  rrfK: z.number().int().min(1).max(200).default(60),
  rerank: z.enum(['none', 'lexical_overlap']).default('none'),
});
export type LexiconRetrievalQuery = z.infer<typeof lexiconRetrievalQuerySchema>;

export const retrievedPassageSchema = z.strictObject({
  chunkId: z.uuid(),
  parentChunkId: z.uuid().nullable(),
  documentId: z.uuid(),
  documentSlug: z.string().min(1),
  versionId: z.uuid(),
  versionNumber: z.number().int().min(1),
  title: z.string().min(1),
  sourceUri: z.string().min(1),
  sourceHash: sha256HexSchema,
  jurisdiction: z.string().min(2),
  classification: policyClassificationSchema,
  effectiveFrom: z.iso.datetime(),
  effectiveUntil: z.iso.datetime().nullable(),
  chunkIndex: z.number().int().min(0),
  sectionPath: z.string(),
  content: z.string().min(1),
  parentContent: z.string().min(1).nullable(),
  score: z.number(),
  sparseRank: z.number().int().min(1).nullable(),
  denseRank: z.number().int().min(1).nullable(),
  embeddingModel: z.string().min(1),
  embeddingVersion: z.string().min(1),
});
export type RetrievedPassage = z.infer<typeof retrievedPassageSchema>;

export const policyCitationClaimSchema = z.strictObject({
  chunkId: z.uuid(),
  versionId: z.uuid(),
  sourceHash: sha256HexSchema,
  quote: z.string().min(1).max(2000),
});
export type PolicyCitationClaim = z.infer<typeof policyCitationClaimSchema>;

export const citationVerificationResultSchema = z.strictObject({
  valid: z.boolean(),
  verifiedCount: z.number().int().min(0),
  rejectedCount: z.number().int().min(0),
  reasons: z.array(z.string()),
});
export type CitationVerificationResult = z.infer<typeof citationVerificationResultSchema>;
