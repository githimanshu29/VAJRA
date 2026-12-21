-- VAJRA Phase 3.2 (Task 6): Keyed pseudonymous data-principal reference on processing_requests.
-- Executed as migration_owner.
-- Enforces at the database boundary that only keyed dp_v1_<64hex> pseudonyms can be persisted
-- (never raw emails, phone numbers, or customer IDs). Because migration 006 restricts app_runtime
-- UPDATE on processing_requests to (status, route, http_status, completed_at), this column is
-- immutable after INSERT.

ALTER TABLE public.processing_requests
  ADD COLUMN IF NOT EXISTS data_principal_ref text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'processing_requests_principal_ref_chk'
  ) THEN
    ALTER TABLE public.processing_requests
      ADD CONSTRAINT processing_requests_principal_ref_chk
      CHECK (data_principal_ref IS NULL OR data_principal_ref ~ '^dp_v1_[a-f0-9]{64}$');
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS processing_requests_tenant_principal_idx
  ON public.processing_requests (tenant_id, data_principal_ref)
  WHERE data_principal_ref IS NOT NULL;
