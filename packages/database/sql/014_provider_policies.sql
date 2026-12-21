-- VAJRA Pre-Phase 5 Security Hardening (Task 1): Authoritative tenant/application provider policies.
-- Executed as migration_owner.
-- Enforces default-deny provider governance: callers can prefer within `allowed_providers`
-- and never authorize unlisted primary or fallback providers.
-- `app_runtime` is strictly SELECT-only under FORCE ROW LEVEL SECURITY.

CREATE TABLE IF NOT EXISTS public.provider_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  application_id uuid NOT NULL,
  allowed_providers text[] NOT NULL DEFAULT '{}'::text[],
  allowed_fallback_providers text[] NOT NULL DEFAULT '{}'::text[],
  policy_version text NOT NULL DEFAULT 'v1',
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT provider_policies_tenant_app_uq UNIQUE (tenant_id, application_id),
  CONSTRAINT provider_policies_tenant_app_fk
    FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.applications (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT provider_policies_version_nonempty_chk
    CHECK (length(btrim(policy_version)) > 0 AND length(policy_version) <= 64),
  CONSTRAINT provider_policies_allowed_valid_chk
    CHECK (
      array_position(allowed_providers, NULL) IS NULL
      AND array_position(allowed_providers, '') IS NULL
    ),
  CONSTRAINT provider_policies_fallback_valid_chk
    CHECK (
      array_position(allowed_fallback_providers, NULL) IS NULL
      AND array_position(allowed_fallback_providers, '') IS NULL
    )
);

CREATE INDEX IF NOT EXISTS provider_policies_tenant_idx
  ON public.provider_policies (tenant_id);

ALTER TABLE public.provider_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.provider_policies FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS provider_policies_app_select ON public.provider_policies;
CREATE POLICY provider_policies_app_select ON public.provider_policies
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

REVOKE ALL ON TABLE public.provider_policies FROM PUBLIC, worker_runtime, auth_lookup, checkpoint_runtime;
GRANT SELECT ON public.provider_policies TO app_runtime;
