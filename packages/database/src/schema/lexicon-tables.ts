import { sql } from 'drizzle-orm';
import {
  check,
  customType,
  foreignKey,
  index,
  integer,
  pgTable,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
  vector,
} from 'drizzle-orm/pg-core';
import { LEXICON_EMBEDDING_DIMENSION } from '@vajra/shared-types';
import { policyClassificationEnum, policyVersionStatusEnum } from './enums.js';
import { tenants } from './tables.js';

const tsvector = customType<{ data: string }>({
  dataType() {
    return 'tsvector';
  },
});

export const policyDocuments = pgTable(
  'policy_documents',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    slug: text('slug').notNull(),
    title: text('title').notNull(),
    jurisdiction: text('jurisdiction').notNull(),
    classification: policyClassificationEnum('classification').notNull().default('internal'),
    sourceUri: text('source_uri').notNull(),
    sourceHash: text('source_hash').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('policy_documents_tenant_id_id_uq').on(table.tenantId, table.id),
    uniqueIndex('policy_documents_tenant_slug_uq').on(table.tenantId, table.slug),
    index('policy_documents_tenant_jurisdiction_idx').on(table.tenantId, table.jurisdiction),
  ],
);

export const policyVersions = pgTable(
  'policy_versions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    documentId: uuid('document_id').notNull(),
    versionNumber: integer('version_number').notNull(),
    status: policyVersionStatusEnum('status').notNull().default('draft'),
    contentHash: text('content_hash').notNull(),
    effectiveFrom: timestamp('effective_from', { withTimezone: true }).notNull(),
    effectiveUntil: timestamp('effective_until', { withTimezone: true }),
    approvedAt: timestamp('approved_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('policy_versions_tenant_id_id_uq').on(table.tenantId, table.id),
    uniqueIndex('policy_versions_tenant_doc_ver_uq').on(
      table.tenantId,
      table.documentId,
      table.versionNumber,
    ),
    foreignKey({
      name: 'policy_versions_tenant_doc_fk',
      columns: [table.tenantId, table.documentId],
      foreignColumns: [policyDocuments.tenantId, policyDocuments.id],
    }).onDelete('restrict'),
    check(
      'policy_versions_effective_window_chk',
      sql`${table.effectiveUntil} IS NULL OR ${table.effectiveUntil} > ${table.effectiveFrom}`,
    ),
    check(
      'policy_versions_approved_timestamp_chk',
      sql`${table.status} <> 'approved' OR ${table.approvedAt} IS NOT NULL`,
    ),
    index('policy_versions_tenant_status_eff_idx').on(
      table.tenantId,
      table.status,
      table.effectiveFrom,
    ),
  ],
);

export const policyChunks = pgTable(
  'policy_chunks',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    documentId: uuid('document_id').notNull(),
    versionId: uuid('version_id').notNull(),
    parentChunkId: uuid('parent_chunk_id'),
    chunkIndex: integer('chunk_index').notNull(),
    sectionPath: text('section_path').notNull().default(''),
    content: text('content').notNull(),
    startOffset: integer('start_offset').notNull(),
    endOffset: integer('end_offset').notNull(),
    tokenCount: integer('token_count').notNull(),
    searchVector: tsvector('search_vector').generatedAlwaysAs(
      (): ReturnType<typeof sql> =>
        sql`to_tsvector('english', coalesce(${tableRef.sectionPath}, '') || ' ' || ${tableRef.content})`,
    ),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('policy_chunks_tenant_id_id_uq').on(table.tenantId, table.id),
    uniqueIndex('policy_chunks_tenant_ver_idx_uq').on(
      table.tenantId,
      table.versionId,
      table.chunkIndex,
    ),
    foreignKey({
      name: 'policy_chunks_tenant_doc_fk',
      columns: [table.tenantId, table.documentId],
      foreignColumns: [policyDocuments.tenantId, policyDocuments.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'policy_chunks_tenant_version_fk',
      columns: [table.tenantId, table.versionId],
      foreignColumns: [policyVersions.tenantId, policyVersions.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'policy_chunks_tenant_parent_fk',
      columns: [table.tenantId, table.parentChunkId],
      foreignColumns: [table.tenantId, table.id],
    }).onDelete('restrict'),
    check(
      'policy_chunks_offsets_chk',
      sql`${table.startOffset} >= 0 AND ${table.endOffset} > ${table.startOffset}`,
    ),
    index('policy_chunks_tenant_version_idx').on(table.tenantId, table.versionId),
    index('policy_chunks_search_vector_gin_idx').using('gin', table.searchVector),
  ],
);

const tableRef = policyChunks;

export const policyEmbeddings = pgTable(
  'policy_embeddings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'restrict' }),
    chunkId: uuid('chunk_id').notNull(),
    versionId: uuid('version_id').notNull(),
    embeddingModel: text('embedding_model').notNull(),
    embeddingVersion: text('embedding_version').notNull(),
    embeddingDimension: integer('embedding_dimension').notNull(),
    embedding: vector('embedding', { dimensions: LEXICON_EMBEDDING_DIMENSION }).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('policy_embeddings_tenant_chunk_model_uq').on(
      table.tenantId,
      table.chunkId,
      table.embeddingModel,
      table.embeddingVersion,
    ),
    foreignKey({
      name: 'policy_embeddings_tenant_chunk_fk',
      columns: [table.tenantId, table.chunkId],
      foreignColumns: [policyChunks.tenantId, policyChunks.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'policy_embeddings_tenant_version_fk',
      columns: [table.tenantId, table.versionId],
      foreignColumns: [policyVersions.tenantId, policyVersions.id],
    }).onDelete('restrict'),
    check(
      'policy_embeddings_dimension_chk',
      sql`${table.embeddingDimension} = ${sql.raw(String(LEXICON_EMBEDDING_DIMENSION))}`,
    ),
    index('policy_embeddings_tenant_version_model_idx').on(
      table.tenantId,
      table.versionId,
      table.embeddingModel,
      table.embeddingVersion,
    ),
  ],
);
