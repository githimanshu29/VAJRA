-- VAJRA Phase 1 Security Hardening: Tighten app_runtime to true least privilege.
-- Runtime gateway code must NOT mint/modify API keys, create/edit applications,
-- delete consent records, or mutate immutable identity/idempotency columns on
-- processing_requests. Execute as migration_owner.

-- Revoke excessive table-level write privileges granted in 002.
REVOKE INSERT, UPDATE, DELETE ON public.applications FROM app_runtime;
REVOKE INSERT, UPDATE, DELETE ON public.api_keys FROM app_runtime;
REVOKE INSERT, UPDATE, DELETE ON public.consent_records FROM app_runtime;
REVOKE UPDATE, DELETE ON public.processing_requests FROM app_runtime;

-- Re-grant strictly scoped column-level UPDATE on processing_requests lifecycle columns only.
GRANT UPDATE (status, route, http_status, completed_at)
  ON public.processing_requests TO app_runtime;

-- Align RLS policies on read-only tables so policy definitions match actual privileges.
DROP POLICY IF EXISTS applications_app_all ON public.applications;
CREATE POLICY applications_app_select ON public.applications
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS api_keys_app_all ON public.api_keys;
CREATE POLICY api_keys_app_select ON public.api_keys
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS consent_records_app_all ON public.consent_records;
CREATE POLICY consent_records_app_select ON public.consent_records
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());
