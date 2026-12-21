-- VAJRA Phase 4 (Slice 4B): Tenant-isolated registry binding opaque LangGraph thread UUIDs
-- to (tenant_id, request_id) with retention expiry. Executed as migration_owner.
-- LangGraph's internal checkpoint tables live separately in schema `langgraph_checkpoint`
-- (012_phase4_checkpoint_schema.sql) and are inaccessible to `app_runtime`.

CREATE TABLE IF NOT EXISTS public.cortex_threads (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  request_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'active',
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT cortex_threads_status_chk
    CHECK (status IN ('active', 'interrupted', 'completed', 'failed', 'expired')),
  CONSTRAINT cortex_threads_tenant_request_fk
    FOREIGN KEY (tenant_id, request_id)
    REFERENCES public.processing_requests (tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS cortex_threads_tenant_request_idx
  ON public.cortex_threads (tenant_id, request_id);
CREATE INDEX IF NOT EXISTS cortex_threads_tenant_expires_idx
  ON public.cortex_threads (tenant_id, expires_at)
  WHERE status <> 'expired';

ALTER TABLE public.cortex_threads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cortex_threads FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS cortex_threads_app_select ON public.cortex_threads;
CREATE POLICY cortex_threads_app_select ON public.cortex_threads
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS cortex_threads_app_insert ON public.cortex_threads;
CREATE POLICY cortex_threads_app_insert ON public.cortex_threads
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS cortex_threads_app_update ON public.cortex_threads;
CREATE POLICY cortex_threads_app_update ON public.cortex_threads
  FOR UPDATE TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

REVOKE ALL ON TABLE public.cortex_threads FROM PUBLIC;
GRANT SELECT, INSERT ON public.cortex_threads TO app_runtime;
GRANT UPDATE (status, updated_at, expires_at) ON public.cortex_threads TO app_runtime;
