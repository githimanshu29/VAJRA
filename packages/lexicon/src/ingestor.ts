import type pg from 'pg';
import { withTenantTransaction } from '@vajra/database';
import { formatPgVector, type EmbeddingProvider } from './embeddings.js';
import { preparePolicyIngestion } from './ingest.js';

export class PolicyVersionConflictError extends Error {
  constructor(slug: string, versionNumber: number) {
    super(
      `Immutable policy version conflict: "${slug}" version ${String(versionNumber)} already exists with a different content hash.`,
    );
    this.name = 'PolicyVersionConflictError';
  }
}

export interface IngestPolicyResult {
  readonly created: boolean;
  readonly documentId: string;
  readonly versionId: string;
  readonly contentHash: string;
  readonly chunkCount: number;
  readonly embeddingCount: number;
}

export interface LexiconIngestor {
  ingestPolicy(rawInput: unknown): Promise<IngestPolicyResult>;
}

export interface CreatePostgresLexiconIngestorOptions {
  /** Must use migration_owner (never app_runtime, which is SELECT-only on Lexicon tables). */
  readonly pool: pg.Pool;
  readonly embeddingProvider: EmbeddingProvider;
  readonly maxChildChars?: number | undefined;
  readonly childOverlapChars?: number | undefined;
}

export function createPostgresLexiconIngestor(
  options: CreatePostgresLexiconIngestorOptions,
): LexiconIngestor {
  return {
    async ingestPolicy(rawInput: unknown): Promise<IngestPolicyResult> {
      const prepared = await preparePolicyIngestion(rawInput, {
        embeddingProvider: options.embeddingProvider,
        maxChildChars: options.maxChildChars,
        childOverlapChars: options.childOverlapChars,
      });

      return withTenantTransaction(options.pool, prepared.document.tenantId, async ({ client }) => {
        const insertedDoc = await client.query<{ id: string }>(
          `INSERT INTO public.policy_documents
             (tenant_id, slug, title, jurisdiction, classification, source_uri, source_hash)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (tenant_id, slug) DO NOTHING
           RETURNING id;`,
          [
            prepared.document.tenantId,
            prepared.document.slug,
            prepared.document.title,
            prepared.document.jurisdiction,
            prepared.document.classification,
            prepared.document.sourceUri,
            prepared.document.sourceHash,
          ],
        );
        let documentId = insertedDoc.rows[0]?.id;
        if (documentId === undefined) {
          const existingDoc = await client.query<{ id: string }>(
            'SELECT id FROM public.policy_documents WHERE tenant_id = $1 AND slug = $2;',
            [prepared.document.tenantId, prepared.document.slug],
          );
          documentId = existingDoc.rows[0]?.id;
        }
        if (documentId === undefined) {
          throw new Error('Failed to resolve policy document.');
        }

        const existingVer = await client.query<{ id: string; content_hash: string }>(
          `SELECT id, content_hash
           FROM public.policy_versions
           WHERE tenant_id = $1 AND document_id = $2 AND version_number = $3;`,
          [prepared.document.tenantId, documentId, prepared.version.versionNumber],
        );
        const existingRow = existingVer.rows[0];
        if (existingRow !== undefined) {
          if (existingRow.content_hash !== prepared.version.contentHash) {
            throw new PolicyVersionConflictError(
              prepared.document.slug,
              prepared.version.versionNumber,
            );
          }
          return {
            created: false,
            documentId,
            versionId: existingRow.id,
            contentHash: existingRow.content_hash,
            chunkCount: 0,
            embeddingCount: 0,
          };
        }

        const verRes = await client.query<{ id: string }>(
          `INSERT INTO public.policy_versions
             (tenant_id, document_id, version_number, status, content_hash, effective_from, effective_until, approved_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id;`,
          [
            prepared.document.tenantId,
            documentId,
            prepared.version.versionNumber,
            prepared.version.status,
            prepared.version.contentHash,
            prepared.version.effectiveFrom.toISOString(),
            prepared.version.effectiveUntil?.toISOString() ?? null,
            prepared.version.approvedAt?.toISOString() ?? null,
          ],
        );
        const versionId = verRes.rows[0]?.id;
        if (versionId === undefined) {
          throw new Error('Failed to insert policy version.');
        }

        const chunkIdByIndex = new Map<number, string>();
        for (let i = 0; i < prepared.chunks.length; i += 1) {
          const chunk = prepared.chunks[i];
          const vector = prepared.embeddings[i];
          if (chunk === undefined || vector === undefined) {
            continue;
          }
          const parentId =
            chunk.parentChunkIndex !== null
              ? (chunkIdByIndex.get(chunk.parentChunkIndex) ?? null)
              : null;

          const chunkRes = await client.query<{ id: string }>(
            `INSERT INTO public.policy_chunks
               (tenant_id, document_id, version_id, parent_chunk_id, chunk_index, section_path, content, start_offset, end_offset, token_count)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             RETURNING id;`,
            [
              prepared.document.tenantId,
              documentId,
              versionId,
              parentId,
              chunk.chunkIndex,
              chunk.sectionPath,
              chunk.content,
              chunk.startOffset,
              chunk.endOffset,
              chunk.tokenCount,
            ],
          );
          const chunkId = chunkRes.rows[0]?.id;
          if (chunkId === undefined) {
            throw new Error('Failed to insert policy chunk.');
          }
          chunkIdByIndex.set(chunk.chunkIndex, chunkId);

          await client.query(
            `INSERT INTO public.policy_embeddings
               (tenant_id, chunk_id, version_id, embedding_model, embedding_version, embedding_dimension, embedding)
             VALUES ($1, $2, $3, $4, $5, $6, $7::vector);`,
            [
              prepared.document.tenantId,
              chunkId,
              versionId,
              prepared.embeddingMetadata.embeddingModel,
              prepared.embeddingMetadata.embeddingVersion,
              prepared.embeddingMetadata.embeddingDimension,
              formatPgVector(vector, prepared.embeddingMetadata.embeddingDimension),
            ],
          );
        }

        return {
          created: true,
          documentId,
          versionId,
          contentHash: prepared.version.contentHash,
          chunkCount: chunkIdByIndex.size,
          embeddingCount: chunkIdByIndex.size,
        };
      });
    },
  };
}
