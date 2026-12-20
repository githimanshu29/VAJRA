-- VAJRA Phase 1 Hardening: Update pre-auth lookup function to return rotation_expires_at.
-- Must run as DB admin after 004_phase1_hardening.sql because replacing RETURNS TABLE requires DROP.

DROP FUNCTION IF EXISTS public.vajra_auth_lookup_api_key(text);

CREATE FUNCTION public.vajra_auth_lookup_api_key(p_key_prefix text)
RETURNS TABLE (
  api_key_id uuid,
  tenant_id uuid,
  application_id uuid,
  key_hash text,
  scopes text[],
  key_status public.vajra_api_key_status,
  expires_at timestamptz,
  rotation_expires_at timestamptz,
  tenant_status public.vajra_tenant_status,
  application_status public.vajra_application_status
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    k.id,
    k.tenant_id,
    k.application_id,
    k.key_hash,
    k.scopes,
    k.status,
    k.expires_at,
    k.rotation_expires_at,
    t.status,
    a.status
  FROM public.api_keys AS k
  INNER JOIN public.tenants AS t ON t.id = k.tenant_id
  INNER JOIN public.applications AS a
    ON a.tenant_id = k.tenant_id AND a.id = k.application_id
  WHERE k.key_prefix = p_key_prefix
  LIMIT 1;
$$;

ALTER FUNCTION public.vajra_auth_lookup_api_key(text) OWNER TO auth_lookup;
REVOKE ALL ON FUNCTION public.vajra_auth_lookup_api_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.vajra_auth_lookup_api_key(text) TO app_runtime;
