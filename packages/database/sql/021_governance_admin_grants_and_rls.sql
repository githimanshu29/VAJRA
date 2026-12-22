-- VAJRA Phase 7+ Governance Admin API: Scoped column-level grants and FORCE RLS policies
-- for `governance_admin`. Executed as migration_owner.
-- `governance_admin` can ONLY read/write same-tenant `provider_policies` and update
-- `applications.allowed_purposes`; it has zero access to api_keys, consent_records,
-- processing_requests, ledger_events, deletion_jobs, or langgraph_checkpoint.

REVOKE ALL ON TABLE public.provider_policies FROM governance_admin;
GRANT SELECT, INSERT, UPDATE (allowed_providers, allowed_fallback_providers, policy_version, enabled, updated_at)
  ON public.provider_policies TO governance_admin;

DROP POLICY IF EXISTS provider_policies_gov_select ON public.provider_policies;
CREATE POLICY provider_policies_gov_select ON public.provider_policies
  FOR SELECT TO governance_admin
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS provider_policies_gov_insert ON public.provider_policies;
CREATE POLICY provider_policies_gov_insert ON public.provider_policies
  FOR INSERT TO governance_admin
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS provider_policies_gov_update ON public.provider_policies;
CREATE POLICY provider_policies_gov_update ON public.provider_policies
  FOR UPDATE TO governance_admin
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

REVOKE ALL ON TABLE public.applications FROM governance_admin;
GRANT SELECT, UPDATE (allowed_purposes, updated_at)
  ON public.applications TO governance_admin;

DROP POLICY IF EXISTS applications_gov_select ON public.applications;
CREATE POLICY applications_gov_select ON public.applications
  FOR SELECT TO governance_admin
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS applications_gov_update ON public.applications;
CREATE POLICY applications_gov_update ON public.applications
  FOR UPDATE TO governance_admin
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());
