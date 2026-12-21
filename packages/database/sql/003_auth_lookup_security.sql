-- VAJRA Phase 1 (Slice 1A): Bind pre-auth lookup function strictly to auth_lookup role.
-- Run as DB admin after 002_phase1_schema_and_rls.sql has executed as migration_owner.

ALTER FUNCTION public.vajra_auth_lookup_api_key(text) OWNER TO auth_lookup;

REVOKE ALL ON FUNCTION public.vajra_auth_lookup_api_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.vajra_auth_lookup_api_key(text) TO app_runtime;
