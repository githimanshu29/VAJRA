-- VAJRA Phase 3 (Slice 3A): Lexicon Policy RAG schema, FTS tsvector, pgvector(384), and FORCE RLS.
-- Executed as migration_owner (NOSUPERUSER).
-- Runtime roles (app_runtime, worker_runtime) receive strictly SELECT-only access:
-- agents and gateway requests may read approved policy evidence, never ingest or mutate it.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'vajra_policy_version_status') THEN
    CREATE TYPE public.vajra_policy_version_status AS ENUM ('draft', 'approved', 'superseded', 'revoked');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'vajra_policy_classification') THEN
    CREATE TYPE public.vajra_policy_classification AS ENUM ('public', 'internal', 'confidential');
  END IF;
END
$$;

CREATE TABLE IF NOT EXISTS public.policy_documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  slug text NOT NULL,
  title text NOT NULL,
  jurisdiction text NOT NULL,
  classification public.vajra_policy_classification NOT NULL DEFAULT 'internal',
  source_uri text NOT NULL,
  source_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT policy_documents_tenant_id_id_uq UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS policy_documents_tenant_slug_uq
  ON public.policy_documents (tenant_id, slug);
CREATE INDEX IF NOT EXISTS policy_documents_tenant_jurisdiction_idx
  ON public.policy_documents (tenant_id, jurisdiction);

CREATE TABLE IF NOT EXISTS public.policy_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  document_id uuid NOT NULL,
  version_number integer NOT NULL,
  status public.vajra_policy_version_status NOT NULL DEFAULT 'draft',
  content_hash text NOT NULL,
  effective_from timestamptz NOT NULL,
  effective_until timestamptz,
  approved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT policy_versions_tenant_id_id_uq UNIQUE (tenant_id, id),
  CONSTRAINT policy_versions_tenant_doc_fk FOREIGN KEY (tenant_id, document_id)
    REFERENCES public.policy_documents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_versions_effective_window_chk
    CHECK (effective_until IS NULL OR effective_until > effective_from),
  CONSTRAINT policy_versions_approved_timestamp_chk
    CHECK (status <> 'approved' OR approved_at IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS policy_versions_tenant_doc_ver_uq
  ON public.policy_versions (tenant_id, document_id, version_number);
CREATE INDEX IF NOT EXISTS policy_versions_tenant_status_eff_idx
  ON public.policy_versions (tenant_id, status, effective_from);

CREATE TABLE IF NOT EXISTS public.policy_chunks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  document_id uuid NOT NULL,
  version_id uuid NOT NULL,
  parent_chunk_id uuid,
  chunk_index integer NOT NULL,
  section_path text NOT NULL DEFAULT '',
  content text NOT NULL,
  start_offset integer NOT NULL,
  end_offset integer NOT NULL,
  token_count integer NOT NULL,
  search_vector tsvector GENERATED ALWAYS AS (
    to_tsvector('english', coalesce(section_path, '') || ' ' || content)
  ) STORED,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT policy_chunks_tenant_id_id_uq UNIQUE (tenant_id, id),
  CONSTRAINT policy_chunks_tenant_doc_fk FOREIGN KEY (tenant_id, document_id)
    REFERENCES public.policy_documents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_chunks_tenant_version_fk FOREIGN KEY (tenant_id, version_id)
    REFERENCES public.policy_versions (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_chunks_tenant_parent_fk FOREIGN KEY (tenant_id, parent_chunk_id)
    REFERENCES public.policy_chunks (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_chunks_offsets_chk CHECK (start_offset >= 0 AND end_offset > start_offset)
);

CREATE UNIQUE INDEX IF NOT EXISTS policy_chunks_tenant_ver_idx_uq
  ON public.policy_chunks (tenant_id, version_id, chunk_index);
CREATE INDEX IF NOT EXISTS policy_chunks_tenant_version_idx
  ON public.policy_chunks (tenant_id, version_id);
CREATE INDEX IF NOT EXISTS policy_chunks_search_vector_gin_idx
  ON public.policy_chunks USING gin (search_vector);

-- Exact search baseline (no approximate HNSW index until benchmarked on real corpus size).
CREATE TABLE IF NOT EXISTS public.policy_embeddings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  chunk_id uuid NOT NULL,
  version_id uuid NOT NULL,
  embedding_model text NOT NULL,
  embedding_version text NOT NULL,
  embedding_dimension integer NOT NULL,
  embedding vector(384) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT policy_embeddings_tenant_chunk_fk FOREIGN KEY (tenant_id, chunk_id)
    REFERENCES public.policy_chunks (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_embeddings_tenant_version_fk FOREIGN KEY (tenant_id, version_id)
    REFERENCES public.policy_versions (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_embeddings_dimension_chk CHECK (embedding_dimension = 384)
);

CREATE UNIQUE INDEX IF NOT EXISTS policy_embeddings_tenant_chunk_model_uq
  ON public.policy_embeddings (tenant_id, chunk_id, embedding_model, embedding_version);
CREATE INDEX IF NOT EXISTS policy_embeddings_tenant_version_model_idx
  ON public.policy_embeddings (tenant_id, version_id, embedding_model, embedding_version);

-- Enable AND force RLS on all 4 Lexicon tables.
ALTER TABLE public.policy_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policy_documents FORCE ROW LEVEL SECURITY;

ALTER TABLE public.policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policy_versions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.policy_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policy_chunks FORCE ROW LEVEL SECURITY;

ALTER TABLE public.policy_embeddings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policy_embeddings FORCE ROW LEVEL SECURITY;

-- Least-privilege runtime grants: SELECT only (no INSERT/UPDATE/DELETE for runtime roles).
REVOKE ALL ON public.policy_documents FROM PUBLIC, app_runtime, worker_runtime;
REVOKE ALL ON public.policy_versions FROM PUBLIC, app_runtime, worker_runtime;
REVOKE ALL ON public.policy_chunks FROM PUBLIC, app_runtime, worker_runtime;
REVOKE ALL ON public.policy_embeddings FROM PUBLIC, app_runtime, worker_runtime;

GRANT SELECT ON public.policy_documents TO app_runtime, worker_runtime;
GRANT SELECT ON public.policy_versions TO app_runtime, worker_runtime;
GRANT SELECT ON public.policy_chunks TO app_runtime, worker_runtime;
GRANT SELECT ON public.policy_embeddings TO app_runtime, worker_runtime;

DROP POLICY IF EXISTS policy_documents_select ON public.policy_documents;
CREATE POLICY policy_documents_select ON public.policy_documents
  FOR SELECT TO app_runtime, worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS policy_versions_select ON public.policy_versions;
CREATE POLICY policy_versions_select ON public.policy_versions
  FOR SELECT TO app_runtime, worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS policy_chunks_select ON public.policy_chunks;
CREATE POLICY policy_chunks_select ON public.policy_chunks
  FOR SELECT TO app_runtime, worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS policy_embeddings_select ON public.policy_embeddings;
CREATE POLICY policy_embeddings_select ON public.policy_embeddings
  FOR SELECT TO app_runtime, worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

-- Controlled ingestion policies for migration_owner (still subject to FORCE RLS & tenant binding).
DROP POLICY IF EXISTS policy_documents_owner_all ON public.policy_documents;
CREATE POLICY policy_documents_owner_all ON public.policy_documents
  FOR ALL TO migration_owner
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS policy_versions_owner_all ON public.policy_versions;
CREATE POLICY policy_versions_owner_all ON public.policy_versions
  FOR ALL TO migration_owner
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS policy_chunks_owner_all ON public.policy_chunks;
CREATE POLICY policy_chunks_owner_all ON public.policy_chunks
  FOR ALL TO migration_owner
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS policy_embeddings_owner_all ON public.policy_embeddings;
CREATE POLICY policy_embeddings_owner_all ON public.policy_embeddings
  FOR ALL TO migration_owner
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());
