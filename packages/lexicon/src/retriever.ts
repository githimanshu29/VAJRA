import type pg from 'pg';
import { withTenantTransaction } from '@vajra/database';
import {
  authorizeSingleProvider,
  LEXICON_EMBEDDING_DIMENSION,
  lexiconRetrievalQuerySchema,
  retrievedPassageSchema,
  type LexiconRetrievalQuery,
  type PolicyClassification,
  type ProviderPolicy,
  type RetrievalMode,
  type RetrievedPassage,
} from '@vajra/shared-types';
import { formatPgVector, type EmbeddingProvider } from './embeddings.js';
import { computeRrfScores, rerankByLexicalOverlap } from './rrf.js';

export class EmbeddingModelMismatchError extends Error {
  constructor(
    expectedModel: string,
    expectedVersion: string,
    actualModel: string,
    actualVersion: string,
  ) {
    super(
      `Embedding model mismatch: query requested ${actualModel}@${actualVersion} but provider is ${expectedModel}@${expectedVersion}.`,
    );
    this.name = 'EmbeddingModelMismatchError';
  }
}

export class InvalidRetrievalQueryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidRetrievalQueryError';
  }
}

export interface LexiconRetrievalResult {
  readonly mode: RetrievalMode;
  readonly rerank: LexiconRetrievalQuery['rerank'];
  readonly expandParent: boolean;
  readonly asOf: string;
  readonly latencyMs: number;
  readonly passages: readonly RetrievedPassage[];
}

export interface LexiconRetriever {
  retrieve(rawQuery: unknown): Promise<LexiconRetrievalResult>;
}

export interface CreatePostgresLexiconRetrieverOptions {
  /** Should use least-privilege app_runtime or worker_runtime (SELECT-only on Lexicon tables). */
  readonly pool: pg.Pool;
  readonly embeddingProvider: EmbeddingProvider;
  /**
   * Optional authoritative tenant/application provider policy.
   * When provided (including `null`), both the embedding model provider ID and any
   * configured reranker provider ID must be permitted before execution.
   */
  readonly providerPolicy?: ProviderPolicy | null | undefined;
  readonly rerankProviderId?: string | undefined;
}

interface RawPassageRow {
  chunk_id: string;
  parent_chunk_id: string | null;
  document_id: string;
  document_slug: string;
  version_id: string;
  version_number: number;
  title: string;
  source_uri: string;
  source_hash: string;
  jurisdiction: string;
  classification: PolicyClassification;
  effective_from: Date | string;
  effective_until: Date | string | null;
  chunk_index: number;
  section_path: string;
  content: string;
  parent_content: string | null;
  score: number;
  embedding_model: string;
  embedding_version: string;
}

function toIsoString(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function rowToPassage(
  row: RawPassageRow,
  score: number,
  sparseRank: number | null,
  denseRank: number | null,
): RetrievedPassage {
  return retrievedPassageSchema.parse({
    chunkId: row.chunk_id,
    parentChunkId: row.parent_chunk_id,
    documentId: row.document_id,
    documentSlug: row.document_slug,
    versionId: row.version_id,
    versionNumber: row.version_number,
    title: row.title,
    sourceUri: row.source_uri,
    sourceHash: row.source_hash,
    jurisdiction: row.jurisdiction,
    classification: row.classification,
    effectiveFrom: toIsoString(row.effective_from),
    effectiveUntil: row.effective_until !== null ? toIsoString(row.effective_until) : null,
    chunkIndex: row.chunk_index,
    sectionPath: row.section_path,
    content: row.content,
    parentContent: row.parent_content,
    score: Math.round(score * 1_000_000) / 1_000_000,
    sparseRank,
    denseRank,
    embeddingModel: row.embedding_model,
    embeddingVersion: row.embedding_version,
  });
}

// Leaf/standalone chunks only so parent chunks never duplicate their own children in top-K.
const LEAF_ONLY_PREDICATE = `NOT EXISTS (
  SELECT 1 FROM public.policy_chunks child
  WHERE child.tenant_id = c.tenant_id AND child.parent_chunk_id = c.id
)`;

const COMMON_SELECT_COLS = `
  c.id AS chunk_id,
  c.parent_chunk_id,
  d.id AS document_id,
  d.slug AS document_slug,
  v.id AS version_id,
  v.version_number,
  d.title,
  d.source_uri,
  v.content_hash AS source_hash,
  d.jurisdiction,
  d.classification,
  v.effective_from,
  v.effective_until,
  c.chunk_index,
  c.section_path,
  c.content,
  CASE WHEN $7::boolean THEN parent.content ELSE NULL END AS parent_content,
  e.embedding_model,
  e.embedding_version
`;

export function createPostgresLexiconRetriever(
  options: CreatePostgresLexiconRetrieverOptions,
): LexiconRetriever {
  return {
    async retrieve(rawQuery: unknown): Promise<LexiconRetrievalResult> {
      const parsed = lexiconRetrievalQuerySchema.safeParse(rawQuery);
      if (!parsed.success) {
        throw new InvalidRetrievalQueryError('Lexicon retrieval query failed schema validation.');
      }
      const query = parsed.data;

      if (
        query.embeddingModel !== options.embeddingProvider.metadata.embeddingModel ||
        query.embeddingVersion !== options.embeddingProvider.metadata.embeddingVersion
      ) {
        throw new EmbeddingModelMismatchError(
          options.embeddingProvider.metadata.embeddingModel,
          options.embeddingProvider.metadata.embeddingVersion,
          query.embeddingModel,
          query.embeddingVersion,
        );
      }

      if (options.providerPolicy !== undefined) {
        if (query.mode === 'dense_vector' || query.mode === 'hybrid_rrf') {
          const embedAuthz = authorizeSingleProvider(
            options.providerPolicy,
            options.embeddingProvider.metadata.embeddingModel,
            'primary',
          );
          if (!embedAuthz.ok) {
            throw embedAuthz.error;
          }
        }
        if (query.rerank !== 'none') {
          const rerankId = options.rerankProviderId ?? query.rerank;
          const rerankAuthz = authorizeSingleProvider(options.providerPolicy, rerankId, 'primary');
          if (!rerankAuthz.ok) {
            throw rerankAuthz.error;
          }
        }
      }

      const asOfIso = query.asOf ?? new Date().toISOString();
      const candidateLimit = Math.max(query.topK * 4, 20);
      const startedAt = process.hrtime.bigint();

      let queryVectorText: string | undefined;
      if (query.mode === 'dense_vector' || query.mode === 'hybrid_rrf') {
        const [vec] = await options.embeddingProvider.embed([query.query]);
        if (vec === undefined) {
          throw new Error('Embedding provider returned no query vector.');
        }
        queryVectorText = formatPgVector(vec, LEXICON_EMBEDDING_DIMENSION);
      }

      const passages = await withTenantTransaction(
        options.pool,
        query.tenantId,
        async ({ client }) => {
          const runSparse = async (): Promise<RawPassageRow[]> => {
            const res = await client.query<RawPassageRow>(
              `SELECT
                 ${COMMON_SELECT_COLS},
                 ts_rank_cd(c.search_vector, websearch_to_tsquery('english', $8))::float8 AS score
               FROM public.policy_chunks c
               JOIN public.policy_versions v
                 ON v.tenant_id = c.tenant_id AND v.id = c.version_id
               JOIN public.policy_documents d
                 ON d.tenant_id = c.tenant_id AND d.id = c.document_id
               JOIN public.policy_embeddings e
                 ON e.tenant_id = c.tenant_id AND e.chunk_id = c.id
               LEFT JOIN public.policy_chunks parent
                 ON parent.tenant_id = c.tenant_id AND parent.id = c.parent_chunk_id
               WHERE c.tenant_id = $1
                 AND v.status = 'approved'
                 AND v.effective_from <= $2::timestamptz
                 AND (v.effective_until IS NULL OR v.effective_until > $2::timestamptz)
                 AND d.classification = ANY($3::public.vajra_policy_classification[])
                 AND ($4::text IS NULL OR d.jurisdiction = $4::text)
                 AND e.embedding_model = $5
                 AND e.embedding_version = $6
                 AND e.embedding_dimension = ${String(LEXICON_EMBEDDING_DIMENSION)}
                 AND ${LEAF_ONLY_PREDICATE}
                 AND c.search_vector @@ websearch_to_tsquery('english', $8)
               ORDER BY score DESC, c.id ASC
               LIMIT $9;`,
              [
                query.tenantId,
                asOfIso,
                query.classifications,
                query.jurisdiction ?? null,
                query.embeddingModel,
                query.embeddingVersion,
                query.expandParent,
                query.query,
                candidateLimit,
              ],
            );
            return res.rows;
          };

          const runDense = async (vectorText: string): Promise<RawPassageRow[]> => {
            const res = await client.query<RawPassageRow>(
              `SELECT
                 ${COMMON_SELECT_COLS},
                 (1.0 - (e.embedding <=> $8::vector))::float8 AS score
               FROM public.policy_chunks c
               JOIN public.policy_versions v
                 ON v.tenant_id = c.tenant_id AND v.id = c.version_id
               JOIN public.policy_documents d
                 ON d.tenant_id = c.tenant_id AND d.id = c.document_id
               JOIN public.policy_embeddings e
                 ON e.tenant_id = c.tenant_id AND e.chunk_id = c.id
               LEFT JOIN public.policy_chunks parent
                 ON parent.tenant_id = c.tenant_id AND parent.id = c.parent_chunk_id
               WHERE c.tenant_id = $1
                 AND v.status = 'approved'
                 AND v.effective_from <= $2::timestamptz
                 AND (v.effective_until IS NULL OR v.effective_until > $2::timestamptz)
                 AND d.classification = ANY($3::public.vajra_policy_classification[])
                 AND ($4::text IS NULL OR d.jurisdiction = $4::text)
                 AND e.embedding_model = $5
                 AND e.embedding_version = $6
                 AND e.embedding_dimension = ${String(LEXICON_EMBEDDING_DIMENSION)}
                 AND ${LEAF_ONLY_PREDICATE}
               ORDER BY (e.embedding <=> $8::vector) ASC, c.id ASC
               LIMIT $9;`,
              [
                query.tenantId,
                asOfIso,
                query.classifications,
                query.jurisdiction ?? null,
                query.embeddingModel,
                query.embeddingVersion,
                query.expandParent,
                vectorText,
                candidateLimit,
              ],
            );
            return res.rows;
          };

          let candidates: RetrievedPassage[];
          if (query.mode === 'sparse_fts') {
            const sparseRows = await runSparse();
            candidates = sparseRows.map((row, idx) => rowToPassage(row, row.score, idx + 1, null));
          } else if (query.mode === 'dense_vector') {
            if (queryVectorText === undefined) {
              throw new Error('Missing query embedding vector.');
            }
            const denseRows = await runDense(queryVectorText);
            candidates = denseRows.map((row, idx) => rowToPassage(row, row.score, null, idx + 1));
          } else {
            if (queryVectorText === undefined) {
              throw new Error('Missing query embedding vector.');
            }
            const sparseRows = await runSparse();
            const denseRows = await runDense(queryVectorText);
            const rowById = new Map<string, RawPassageRow>();
            for (const row of sparseRows) rowById.set(row.chunk_id, row);
            for (const row of denseRows) rowById.set(row.chunk_id, row);

            const fused = computeRrfScores(
              sparseRows.map((r) => r.chunk_id),
              denseRows.map((r) => r.chunk_id),
              { rrfK: query.rrfK, topK: query.rerank === 'none' ? query.topK : candidateLimit },
            );

            candidates = fused.flatMap((entry) => {
              const row = rowById.get(entry.chunkId);
              if (row === undefined) return [];
              return [rowToPassage(row, entry.score, entry.sparseRank, entry.denseRank)];
            });
          }

          if (query.rerank === 'lexical_overlap') {
            return rerankByLexicalOverlap(query.query, candidates, query.topK);
          }
          return candidates.slice(0, query.topK);
        },
      );

      const latencyMs =
        Math.round((Number(process.hrtime.bigint() - startedAt) / 1_000_000) * 100) / 100;
      return {
        mode: query.mode,
        rerank: query.rerank,
        expandParent: query.expandParent,
        asOf: asOfIso,
        latencyMs,
        passages,
      };
    },
  };
}
