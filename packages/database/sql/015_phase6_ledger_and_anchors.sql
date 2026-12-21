-- VAJRA Phase 6: Tamper-evident hash-chained Ledger and externally signed Merkle anchors.
-- Executed as migration_owner.
-- Design note: tamper-EVIDENT, NOT tamper-proof. Ed25519 private signing keys and
-- retention-locked anchor receipts reside strictly OUTSIDE PostgreSQL.
-- No raw prompts, raw PII, API keys, or Vault mappings are stored in these tables.

CREATE TABLE IF NOT EXISTS public.ledger_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  seq_num bigint NOT NULL,
  occurred_at timestamptz NOT NULL,
  -- Intentionally no FK to processing_requests so Phase 7 deletion sagas can remove
  -- customer request records without breaking pseudonymous hash-chain history.
  request_id uuid,
  correlation_id text NOT NULL,
  trace_id text,
  event_type text NOT NULL,
  outcome text NOT NULL,
  actor_type public.vajra_actor_type NOT NULL,
  actor_id uuid,
  policy_version text,
  detector_version text,
  router_version text,
  agent_version text,
  prev_hash text NOT NULL,
  event_hash text NOT NULL,
  signing_key_id text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  CONSTRAINT ledger_events_tenant_seq_uq UNIQUE (tenant_id, seq_num),
  CONSTRAINT ledger_events_tenant_hash_uq UNIQUE (tenant_id, event_hash),
  CONSTRAINT ledger_events_seq_pos_chk CHECK (seq_num >= 1),
  CONSTRAINT ledger_events_prev_hash_chk CHECK (prev_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT ledger_events_event_hash_chk CHECK (event_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT ledger_events_trace_id_chk CHECK (trace_id IS NULL OR trace_id ~ '^[a-f0-9]{32}$')
);

CREATE INDEX IF NOT EXISTS ledger_events_tenant_occurred_idx
  ON public.ledger_events (tenant_id, occurred_at);

CREATE TABLE IF NOT EXISTS public.ledger_anchors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE RESTRICT,
  from_seq bigint NOT NULL,
  to_seq bigint NOT NULL,
  event_count integer NOT NULL,
  merkle_root text NOT NULL,
  last_event_hash text NOT NULL,
  signing_key_id text NOT NULL,
  signature text NOT NULL,
  external_anchor_uri text NOT NULL,
  anchor_receipt_hash text NOT NULL,
  anchored_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT ledger_anchors_tenant_range_uq UNIQUE (tenant_id, from_seq, to_seq),
  CONSTRAINT ledger_anchors_seq_range_chk CHECK (from_seq >= 1 AND to_seq >= from_seq),
  CONSTRAINT ledger_anchors_count_chk CHECK (event_count >= 1 AND event_count = (to_seq - from_seq + 1)),
  CONSTRAINT ledger_anchors_merkle_root_chk CHECK (merkle_root ~ '^[a-f0-9]{64}$'),
  CONSTRAINT ledger_anchors_last_hash_chk CHECK (last_event_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT ledger_anchors_receipt_hash_chk CHECK (anchor_receipt_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT ledger_anchors_key_id_chk CHECK (length(btrim(signing_key_id)) > 0)
);

CREATE INDEX IF NOT EXISTS ledger_anchors_tenant_to_seq_idx
  ON public.ledger_anchors (tenant_id, to_seq);

ALTER TABLE public.ledger_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ledger_events FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ledger_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ledger_anchors FORCE ROW LEVEL SECURITY;

-- Append-only: ZERO UPDATE or DELETE policies/grants for any runtime role.
DROP POLICY IF EXISTS ledger_events_app_select ON public.ledger_events;
CREATE POLICY ledger_events_app_select ON public.ledger_events
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS ledger_events_app_insert ON public.ledger_events;
CREATE POLICY ledger_events_app_insert ON public.ledger_events
  FOR INSERT TO app_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS ledger_events_worker_select ON public.ledger_events;
CREATE POLICY ledger_events_worker_select ON public.ledger_events
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS ledger_anchors_app_select ON public.ledger_anchors;
CREATE POLICY ledger_anchors_app_select ON public.ledger_anchors
  FOR SELECT TO app_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS ledger_anchors_worker_select ON public.ledger_anchors;
CREATE POLICY ledger_anchors_worker_select ON public.ledger_anchors
  FOR SELECT TO worker_runtime
  USING (tenant_id = public.vajra_current_tenant_id());

DROP POLICY IF EXISTS ledger_anchors_worker_insert ON public.ledger_anchors;
CREATE POLICY ledger_anchors_worker_insert ON public.ledger_anchors
  FOR INSERT TO worker_runtime
  WITH CHECK (tenant_id = public.vajra_current_tenant_id());

REVOKE ALL ON TABLE public.ledger_events FROM PUBLIC, auth_lookup, checkpoint_runtime;
REVOKE ALL ON TABLE public.ledger_anchors FROM PUBLIC, auth_lookup, checkpoint_runtime;

GRANT SELECT, INSERT ON public.ledger_events TO app_runtime;
GRANT SELECT ON public.ledger_events TO worker_runtime;

GRANT SELECT ON public.ledger_anchors TO app_runtime;
GRANT SELECT, INSERT ON public.ledger_anchors TO worker_runtime;
