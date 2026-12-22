-- VAJRA Phase 7: Data-principal deletion saga, transactional outbox, and narrow worker_runtime erasure grants.
-- Executed as migration_owner.
-- Note: `provider_deletion_claimed` is hard-constrained FALSE in PostgreSQL so VAJRA
-- never falsely claims unverified external LLM provider-side deletion.

CREATE TABLE IF NOT EXISTS public.deletion_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  application_id uuid NOT NULL,
  requested_by_api_key_id uuid NOT NULL,
  correlation_id text NOT NULL,
  trace_id text,
  idempotency_key text NOT NULL,
  -- Keyed tenant-scoped HMAC-SHA256 pseudonym only — never store raw principal identifiers.
  data_principal_ref text NOT NULL,
  reason_code text NOT NULL DEFAULT 'data_principal_erasure',
  status text NOT NULL DEFAULT 'queued',
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 3,
  step_results jsonb NOT NULL DEFAULT '{}'::jsonb,
  provider_deletion_claimed boolean NOT NULL DEFAULT false,
  last_error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT deletion_jobs_tenant_idempotency_uq UNIQUE (tenant_id, idempotency_key),
  CONSTRAINT deletion_jobs_principal_ref_chk CHECK (data_principal_ref ~ '^dp_v1_[a-f0-9]{64}$'),
  CONSTRAINT deletion_jobs_status_chk
    CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'dead_letter')),
  CONSTRAINT deletion_jobs_attempts_chk CHECK (attempts >= 0 AND max_attempts >= 1 AND max_attempts <= 20),
  CONSTRAINT deletion_jobs_provider_claim_chk CHECK (provider_deletion_claimed = false),
  CONSTRAINT deletion_jobs_trace_id_chk CHECK (trace_id IS NULL OR trace_id ~ '^[a-f0-9]{32}$'),
  CONSTRAINT deletion_jobs_tenant_app_fk
    FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.applications (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT deletion_jobs_tenant_key_fk
    FOREIGN KEY (tenant_id, requested_by_api_key_id)
    REFERENCES public.api_keys (tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS deletion_jobs_tenant_status_idx
  ON public.deletion_jobs (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS public.outbox_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  job_type text NOT NULL,
  aggregate_id uuid NOT NULL,
  idempotency_key text NOT NULL,
  trace_id text,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 5,
  last_error_code text,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  dispatched_at timestamptz,
  CONSTRAINT outbox_events_tenant_type_key_uq UNIQUE (tenant_id, job_type, idempotency_key),
  CONSTRAINT outbox_events_status_chk CHECK (status IN ('pending', 'dispatched', 'dead_letter')),
  CONSTRAINT outbox_events_attempts_chk CHECK (attempts >= 0 AND max_attempts >= 1 AND max_attempts <= 50),
  CONSTRAINT outbox_events_trace_id_chk CHECK (trace_id IS NULL OR trace_id ~ '^[a-f0-9]{32}$')
);

CREATE INDEX IF NOT EXISTS outbox_events_pending_idx
  ON public.outbox_events (tenant_id, status, next_attempt_at);

ALTER TABLE public.deletion_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deletion_jobs FORCE ROW LEVEL SECURITY;

ALTER TABLE public.outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_events FORCE ROW LEVEL SECURITY;

-- deletion_jobs policies
DROP POLICY IF EXISTS deletion_jobs_app_select ON public.deletion_jobs;
CREATE POLICY deletion_jobs_app_select ON public.deletion_jobs
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS deletion_jobs_app_insert ON public.deletion_jobs;
CREATE POLICY deletion_jobs_app_insert ON public.deletion_jobs
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS deletion_jobs_app_retry_update ON public.deletion_jobs;
CREATE POLICY deletion_jobs_app_retry_update ON public.deletion_jobs
  FOR UPDATE TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS deletion_jobs_worker_select ON public.deletion_jobs;
CREATE POLICY deletion_jobs_worker_select ON public.deletion_jobs
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS deletion_jobs_worker_update ON public.deletion_jobs;
CREATE POLICY deletion_jobs_worker_update ON public.deletion_jobs
  FOR UPDATE TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

-- outbox_events policies
DROP POLICY IF EXISTS outbox_events_app_select ON public.outbox_events;
CREATE POLICY outbox_events_app_select ON public.outbox_events
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS outbox_events_app_insert ON public.outbox_events;
CREATE POLICY outbox_events_app_insert ON public.outbox_events
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS outbox_events_worker_select ON public.outbox_events;
CREATE POLICY outbox_events_worker_select ON public.outbox_events
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS outbox_events_worker_update ON public.outbox_events;
CREATE POLICY outbox_events_worker_update ON public.outbox_events
  FOR UPDATE TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

REVOKE ALL ON TABLE public.deletion_jobs FROM PUBLIC, auth_lookup, checkpoint_runtime;
REVOKE ALL ON TABLE public.outbox_events FROM PUBLIC, auth_lookup, checkpoint_runtime;

GRANT SELECT, INSERT ON public.deletion_jobs TO app_runtime;
-- Allow API retry endpoint strictly to requeue status/attempts/updated_at (never mutate principal ref or claim).
GRANT UPDATE (status, attempts, last_error_code, updated_at, completed_at)
  ON public.deletion_jobs TO app_runtime;

GRANT SELECT ON public.deletion_jobs TO worker_runtime;
GRANT UPDATE (status, attempts, step_results, last_error_code, updated_at, completed_at)
  ON public.deletion_jobs TO worker_runtime;

GRANT SELECT, INSERT ON public.outbox_events TO app_runtime;
GRANT SELECT ON public.outbox_events TO worker_runtime;
GRANT UPDATE (status, attempts, last_error_code, next_attempt_at, dispatched_at)
  ON public.outbox_events TO worker_runtime;

-- Narrow worker_runtime erasure grants on existing tenant-scoped tables.
-- processing_requests keeps immutable decision/audit FK integrity by clearing ONLY data_principal_ref.
DROP POLICY IF EXISTS processing_requests_worker_select ON public.processing_requests;
CREATE POLICY processing_requests_worker_select ON public.processing_requests
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS processing_requests_worker_anonymize ON public.processing_requests;
CREATE POLICY processing_requests_worker_anonymize ON public.processing_requests
  FOR UPDATE TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

GRANT SELECT ON public.processing_requests TO worker_runtime;
GRANT UPDATE (data_principal_ref) ON public.processing_requests TO worker_runtime;

DROP POLICY IF EXISTS consent_records_worker_select ON public.consent_records;
CREATE POLICY consent_records_worker_select ON public.consent_records
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS consent_records_worker_delete ON public.consent_records;
CREATE POLICY consent_records_worker_delete ON public.consent_records
  FOR DELETE TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

GRANT SELECT, DELETE ON public.consent_records TO worker_runtime;
