-- VAJRA Phase 1 (Slice 1A): Core multi-tenant schema, monotonic decision check,
-- FORCE ROW LEVEL SECURITY, and least-privilege grants.
-- Execute as migration_owner (never superuser, never app_runtime).

CREATE TYPE public.vajra_tenant_status AS ENUM ('active', 'suspended', 'offboarding');
CREATE TYPE public.vajra_member_role AS ENUM ('owner', 'admin', 'reviewer', 'viewer');
CREATE TYPE public.vajra_member_status AS ENUM ('invited', 'active', 'suspended');
CREATE TYPE public.vajra_app_environment AS ENUM ('development', 'staging', 'production');
CREATE TYPE public.vajra_application_status AS ENUM ('active', 'disabled');
CREATE TYPE public.vajra_api_key_status AS ENUM ('active', 'rotating', 'revoked', 'expired');
CREATE TYPE public.vajra_consent_status AS ENUM ('granted', 'withdrawn', 'expired');
CREATE TYPE public.vajra_request_status AS ENUM (
  'received',
  'processing',
  'completed',
  'blocked',
  'pending_approval',
  'failed'
);
CREATE TYPE public.vajra_decision_level AS ENUM (
  'ALLOW_UNMODIFIED',
  'ALLOW_REDACTED',
  'REQUIRE_HUMAN_APPROVAL',
  'BLOCK'
);
CREATE TYPE public.vajra_decision_route AS ENUM ('deterministic_fast_path', 'agentic_analysis');
CREATE TYPE public.vajra_actor_type AS ENUM ('api_key', 'member', 'system', 'worker');

-- Transaction-local tenant context reader. Missing or empty value evaluates to NULL (fail closed).
CREATE OR REPLACE FUNCTION public.vajra_current_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid;
$$;

-- Monotonic decision rank helper matching @vajra/warden lattice ordering.
CREATE OR REPLACE FUNCTION public.vajra_decision_rank(level public.vajra_decision_level)
RETURNS integer
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
  SELECT CASE level
    WHEN 'ALLOW_UNMODIFIED' THEN 0
    WHEN 'ALLOW_REDACTED' THEN 1
    WHEN 'REQUIRE_HUMAN_APPROVAL' THEN 2
    WHEN 'BLOCK' THEN 3
  END;
$$;

CREATE TABLE public.tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug text NOT NULL UNIQUE,
  display_name text NOT NULL,
  status public.vajra_tenant_status NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.tenant_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  email text NOT NULL,
  role public.vajra_member_role NOT NULL,
  status public.vajra_member_status NOT NULL DEFAULT 'invited',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT tenant_members_tenant_id_id_uq UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX tenant_members_tenant_email_uq ON public.tenant_members (tenant_id, email);
CREATE INDEX tenant_members_tenant_idx ON public.tenant_members (tenant_id);

CREATE TABLE public.applications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  name text NOT NULL,
  slug text NOT NULL,
  environment public.vajra_app_environment NOT NULL DEFAULT 'development',
  status public.vajra_application_status NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT applications_tenant_id_id_uq UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX applications_tenant_slug_uq ON public.applications (tenant_id, slug);
CREATE INDEX applications_tenant_idx ON public.applications (tenant_id);

CREATE TABLE public.api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  application_id uuid NOT NULL,
  key_prefix text NOT NULL UNIQUE,
  key_hash text NOT NULL,
  label text NOT NULL,
  scopes text[] NOT NULL DEFAULT '{}'::text[],
  status public.vajra_api_key_status NOT NULL DEFAULT 'active',
  expires_at timestamptz,
  rotated_from_key_id uuid,
  last_used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT api_keys_tenant_id_id_uq UNIQUE (tenant_id, id),
  CONSTRAINT api_keys_tenant_app_fk FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.applications (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT api_keys_rotated_from_same_tenant_fk FOREIGN KEY (tenant_id, rotated_from_key_id)
    REFERENCES public.api_keys (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX api_keys_tenant_idx ON public.api_keys (tenant_id);
CREATE INDEX api_keys_tenant_app_idx ON public.api_keys (tenant_id, application_id);

CREATE TABLE public.consent_records (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  subject_ref text NOT NULL,
  purpose text NOT NULL,
  status public.vajra_consent_status NOT NULL,
  source text NOT NULL,
  granted_at timestamptz,
  withdrawn_at timestamptz,
  expires_at timestamptz,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT consent_records_tenant_id_id_uq UNIQUE (tenant_id, id)
);
CREATE INDEX consent_records_tenant_subject_purpose_idx
  ON public.consent_records (tenant_id, subject_ref, purpose);

CREATE TABLE public.processing_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  application_id uuid NOT NULL,
  api_key_id uuid NOT NULL,
  correlation_id text NOT NULL,
  idempotency_key text,
  status public.vajra_request_status NOT NULL DEFAULT 'received',
  route public.vajra_decision_route,
  model text NOT NULL,
  purpose text,
  http_status integer,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT processing_requests_tenant_id_id_uq UNIQUE (tenant_id, id),
  CONSTRAINT processing_requests_tenant_app_fk FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.applications (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT processing_requests_tenant_api_key_fk FOREIGN KEY (tenant_id, api_key_id)
    REFERENCES public.api_keys (tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX processing_requests_tenant_idempotency_uq
  ON public.processing_requests (tenant_id, idempotency_key);
CREATE INDEX processing_requests_tenant_created_idx
  ON public.processing_requests (tenant_id, created_at);

CREATE TABLE public.security_decisions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  request_id uuid NOT NULL,
  base_decision public.vajra_decision_level NOT NULL,
  final_decision public.vajra_decision_level NOT NULL,
  route public.vajra_decision_route NOT NULL,
  policy_version text NOT NULL,
  reason_code text NOT NULL,
  rule_ids text[] NOT NULL DEFAULT '{}'::text[],
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT security_decisions_tenant_id_id_uq UNIQUE (tenant_id, id),
  CONSTRAINT security_decisions_tenant_request_fk FOREIGN KEY (tenant_id, request_id)
    REFERENCES public.processing_requests (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT security_decisions_monotonic_chk CHECK (
    public.vajra_decision_rank(final_decision) >= public.vajra_decision_rank(base_decision)
  )
);
CREATE INDEX security_decisions_tenant_request_idx
  ON public.security_decisions (tenant_id, request_id);

CREATE TABLE public.audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  request_id uuid,
  correlation_id text NOT NULL,
  event_type text NOT NULL,
  outcome text NOT NULL,
  actor_type public.vajra_actor_type NOT NULL,
  actor_id uuid,
  policy_version text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT audit_events_tenant_request_fk FOREIGN KEY (tenant_id, request_id)
    REFERENCES public.processing_requests (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX audit_events_tenant_created_idx ON public.audit_events (tenant_id, created_at);

-- Enable AND force RLS on every tenant-owned table.
ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;

ALTER TABLE public.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.applications FORCE ROW LEVEL SECURITY;

ALTER TABLE public.api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.api_keys FORCE ROW LEVEL SECURITY;

ALTER TABLE public.consent_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.consent_records FORCE ROW LEVEL SECURITY;

ALTER TABLE public.processing_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.processing_requests FORCE ROW LEVEL SECURITY;

ALTER TABLE public.security_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_decisions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events FORCE ROW LEVEL SECURITY;

-- Tenant-isolation policies scoped explicitly to app_runtime.
CREATE POLICY tenants_app_select ON public.tenants
  FOR SELECT TO app_runtime
  USING (id = public.vajra_current_tenant_id());

CREATE POLICY tenant_members_app_select ON public.tenant_members
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY applications_app_all ON public.applications
  FOR ALL TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY api_keys_app_all ON public.api_keys
  FOR ALL TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY consent_records_app_all ON public.consent_records
  FOR ALL TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY processing_requests_app_all ON public.processing_requests
  FOR ALL TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

-- Immutable decision and audit rows for app_runtime (SELECT + INSERT only).
CREATE POLICY security_decisions_app_select ON public.security_decisions
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY security_decisions_app_insert ON public.security_decisions
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY audit_events_app_select ON public.audit_events
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

CREATE POLICY audit_events_app_insert ON public.audit_events
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

-- Narrow pre-auth lookup policies strictly for the non-login auth_lookup role.
-- app_runtime is never granted membership in auth_lookup.
CREATE POLICY tenants_auth_lookup_select ON public.tenants
  FOR SELECT TO auth_lookup
  USING (true);

CREATE POLICY applications_auth_lookup_select ON public.applications
  FOR SELECT TO auth_lookup
  USING (true);

CREATE POLICY api_keys_auth_lookup_select ON public.api_keys
  FOR SELECT TO auth_lookup
  USING (true);

-- Least-privilege table/column grants.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON public.tenants TO app_runtime;
GRANT SELECT ON public.tenant_members TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON public.applications TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON public.api_keys TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.consent_records TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON public.processing_requests TO app_runtime;
GRANT SELECT, INSERT ON public.security_decisions TO app_runtime;
GRANT SELECT, INSERT ON public.audit_events TO app_runtime;

GRANT SELECT (id, status) ON public.tenants TO auth_lookup;
GRANT SELECT (id, tenant_id, status) ON public.applications TO auth_lookup;
GRANT SELECT (id, tenant_id, application_id, key_prefix, key_hash, scopes, status, expires_at)
  ON public.api_keys TO auth_lookup;

-- Pre-auth credential lookup returning at most one matching key_prefix row.
-- Ownership is transferred to auth_lookup in 003_auth_lookup_security.sql.
CREATE OR REPLACE FUNCTION public.vajra_auth_lookup_api_key(p_key_prefix text)
RETURNS TABLE (
  api_key_id uuid,
  tenant_id uuid,
  application_id uuid,
  key_hash text,
  scopes text[],
  key_status public.vajra_api_key_status,
  expires_at timestamptz,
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
    t.status,
    a.status
  FROM public.api_keys AS k
  INNER JOIN public.tenants AS t ON t.id = k.tenant_id
  INNER JOIN public.applications AS a
    ON a.tenant_id = k.tenant_id AND a.id = k.application_id
  WHERE k.key_prefix = p_key_prefix
  LIMIT 1;
$$;
