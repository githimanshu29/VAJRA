-- VAJRA Phase 4 (Slice 4C): ADR-0006 single-use approval grants (NO payload escrow).
-- Executed as migration_owner.
-- Stores metadata and SHA-256 nonce_hash only — never raw prompts, raw PII, or raw tokens.

CREATE TABLE IF NOT EXISTS public.approval_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  application_id uuid NOT NULL,
  request_id uuid NOT NULL,
  decision_id uuid NOT NULL,
  payload_digest text NOT NULL,
  digest_version text NOT NULL DEFAULT 'sha256-canon-v1',
  policy_version text NOT NULL,
  decision_version integer NOT NULL DEFAULT 1,
  approved_rule_ids text[] NOT NULL DEFAULT '{}'::text[],
  approver_id uuid NOT NULL,
  approver_actor_type public.vajra_actor_type NOT NULL,
  nonce_hash text NOT NULL,
  state text NOT NULL DEFAULT 'issued',
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  consumed_by_request_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT approval_grants_tenant_nonce_uq UNIQUE (tenant_id, nonce_hash),
  CONSTRAINT approval_grants_digest_chk CHECK (payload_digest ~ '^[a-f0-9]{64}$'),
  CONSTRAINT approval_grants_nonce_hash_chk CHECK (nonce_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT approval_grants_state_chk
    CHECK (state IN ('issued', 'consumed', 'expired', 'revoked')),
  CONSTRAINT approval_grants_approver_actor_chk
    CHECK (approver_actor_type IN ('api_key', 'member')),
  CONSTRAINT approval_grants_tenant_app_fk
    FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.applications (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT approval_grants_tenant_request_fk
    FOREIGN KEY (tenant_id, request_id)
    REFERENCES public.processing_requests (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT approval_grants_tenant_decision_fk
    FOREIGN KEY (tenant_id, decision_id)
    REFERENCES public.security_decisions (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT approval_grants_tenant_consumed_req_fk
    FOREIGN KEY (tenant_id, consumed_by_request_id)
    REFERENCES public.processing_requests (tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS approval_grants_tenant_request_idx
  ON public.approval_grants (tenant_id, request_id);
CREATE INDEX IF NOT EXISTS approval_grants_tenant_expires_idx
  ON public.approval_grants (tenant_id, expires_at)
  WHERE state = 'issued';

ALTER TABLE public.approval_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approval_grants FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS approval_grants_app_select ON public.approval_grants;
CREATE POLICY approval_grants_app_select ON public.approval_grants
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS approval_grants_app_insert ON public.approval_grants;
CREATE POLICY approval_grants_app_insert ON public.approval_grants
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS approval_grants_app_update ON public.approval_grants;
CREATE POLICY approval_grants_app_update ON public.approval_grants
  FOR UPDATE TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id())
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

REVOKE ALL ON TABLE public.approval_grants FROM PUBLIC;
GRANT SELECT, INSERT ON public.approval_grants TO app_runtime;
-- Immutable bindings (tenant/app/request/decision/digest/policy/rules/nonce_hash/expires_at).
GRANT UPDATE (state, consumed_at, consumed_by_request_id)
  ON public.approval_grants TO app_runtime;
