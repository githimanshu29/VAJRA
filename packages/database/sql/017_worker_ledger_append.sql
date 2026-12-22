-- VAJRA Phase 7 follow-up: allow worker_runtime to append ONLY worker-attributed
-- deletion saga events to the append-only public.ledger_events table inside the active
-- transaction-local tenant context. Zero UPDATE or DELETE privileges are granted.
-- Executed as migration_owner.

DROP POLICY IF EXISTS ledger_events_worker_insert ON public.ledger_events;
CREATE POLICY ledger_events_worker_insert ON public.ledger_events
  FOR INSERT TO worker_runtime
  WITH CHECK (
    tenant_id = public.vajra_current_tenant_id()
    AND actor_type = 'worker'
  );

GRANT INSERT ON public.ledger_events TO worker_runtime;
