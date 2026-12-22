-- VAJRA Phase 7+ remediation: minimal append-only consent/withdrawal/erasure evidence
-- and retention expiry on deletion_jobs.
-- Executed as migration_owner.
-- Note: data_principal_ref (`dp_v1_<64hex>`) is KEYED PSEUDONYMIZED DATA, not irreversible
-- anonymization. Retention limits and key-rotation/deletion policy govern its lifecycle.

CREATE TABLE IF NOT EXISTS public.consent_evidence_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  data_principal_ref text NOT NULL,
  purpose text NOT NULL,
  event_type text NOT NULL,
  source_ref text NOT NULL,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  retention_expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 years'),
  CONSTRAINT consent_evidence_principal_ref_chk CHECK (data_principal_ref ~ '^dp_v1_[a-f0-9]{64}$'),
  CONSTRAINT consent_evidence_type_chk CHECK (event_type IN ('granted', 'withdrawn', 'erased'))
);

CREATE INDEX IF NOT EXISTS consent_evidence_tenant_principal_idx
  ON public.consent_evidence_events (tenant_id, data_principal_ref, occurred_at);

ALTER TABLE public.consent_evidence_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.consent_evidence_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS consent_evidence_app_select ON public.consent_evidence_events;
CREATE POLICY consent_evidence_app_select ON public.consent_evidence_events
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS consent_evidence_worker_select ON public.consent_evidence_events;
CREATE POLICY consent_evidence_worker_select ON public.consent_evidence_events
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS consent_evidence_worker_insert ON public.consent_evidence_events;
CREATE POLICY consent_evidence_worker_insert ON public.consent_evidence_events
  FOR INSERT TO worker_runtime
  WITH CHECK (
    tenant_id = public.vajra_current_tenant_id()
    AND event_type IN ('withdrawn', 'erased')
  );

REVOKE ALL ON TABLE public.consent_evidence_events FROM PUBLIC, auth_lookup, checkpoint_runtime;
GRANT SELECT ON public.consent_evidence_events TO app_runtime;
GRANT SELECT, INSERT ON public.consent_evidence_events TO worker_runtime;

ALTER TABLE public.deletion_jobs
  ADD COLUMN IF NOT EXISTS retention_expires_at timestamptz NOT NULL DEFAULT (now() + interval '90 days');

-- Allow worker_runtime to purge ONLY completed deletion_jobs past their retention_expires_at.
DROP POLICY IF EXISTS deletion_jobs_worker_purge_expired ON public.deletion_jobs;
CREATE POLICY deletion_jobs_worker_purge_expired ON public.deletion_jobs
  FOR DELETE TO worker_runtime
  USING (
    tenant_id = public.vajra_current_tenant_id()
    AND status = 'completed'
    AND retention_expires_at <= now()
  );

GRANT DELETE ON public.deletion_jobs TO worker_runtime;
