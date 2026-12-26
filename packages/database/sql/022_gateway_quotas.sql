-- Aggregate counters only. Runtime can consume a slot, never read or reset counters.
BEGIN;
CREATE TABLE IF NOT EXISTS public.vajra_quota_windows (
  bucket text PRIMARY KEY,
  expires_at timestamptz NOT NULL,
  used integer NOT NULL CHECK (used >= 0),
  paused_until timestamptz NOT NULL DEFAULT '-infinity'
);
REVOKE ALL ON public.vajra_quota_windows FROM PUBLIC, app_runtime, worker_runtime, governance_admin;

-- Return zero on admission, otherwise the remaining pause in milliseconds.
-- Never expose the current usage of a different tenant or key.
CREATE OR REPLACE FUNCTION public.vajra_take_slot(
  p_bucket text, p_limit integer, p_window_ms integer, p_pause_ms integer
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER STRICT
SET search_path = pg_catalog, pg_temp
SET lock_timeout = '750ms'
AS $$
DECLARE
  t timestamptz := statement_timestamp();
  delay_until timestamptz;
BEGIN
  IF p_bucket !~ '^((tenant|key):[a-f0-9]{64}|provider:(groq|gemini))$'
     OR p_limit NOT BETWEEN 1 AND 1000000 OR p_window_ms NOT BETWEEN 1000 AND 3600000
     OR p_pause_ms NOT BETWEEN 0 AND 3600000
     OR (p_pause_ms > 0 AND p_bucket NOT LIKE 'provider:%') THEN
    RAISE EXCEPTION 'Invalid quota settings';
  END IF;

  INSERT INTO public.vajra_quota_windows AS q (bucket, expires_at, used, paused_until)
  VALUES (p_bucket, t + p_window_ms * interval '1 ms',
    CASE WHEN p_pause_ms > 0 THEN 0 ELSE 1 END,
    CASE WHEN p_pause_ms > 0 THEN t + p_pause_ms * interval '1 ms' ELSE '-infinity'::timestamptz END)
  ON CONFLICT (bucket) DO UPDATE SET
    paused_until = GREATEST(q.paused_until, EXCLUDED.paused_until),
    expires_at = CASE WHEN q.expires_at <= t THEN EXCLUDED.expires_at ELSE q.expires_at END,
    used = CASE WHEN q.expires_at <= t THEN EXCLUDED.used
                WHEN p_pause_ms > 0 OR q.paused_until > t THEN q.used
                ELSE LEAST(q.used + 1, 1000001) END
  RETURNING GREATEST(q.paused_until,
    CASE WHEN q.used > p_limit THEN q.expires_at ELSE t END) INTO delay_until;
  RETURN GREATEST(0, ceil(extract(epoch FROM (delay_until-t))*1000)::integer);
END;
$$;
REVOKE ALL ON FUNCTION public.vajra_take_slot(text,integer,integer,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.vajra_take_slot(text,integer,integer,integer) TO app_runtime;

-- Runtime can check the required migrations without reading the migration ledger.
CREATE OR REPLACE VIEW public.vajra_gateway_schema_ready AS
  SELECT count(*) = 4 AS ready FROM public.vajra_schema_migrations
  WHERE name IN ('019_tighten_checkpoint_runtime.sql', '020_governance_admin_role.sql',
                 '021_governance_admin_grants_and_rls.sql', '022_gateway_quotas.sql');
REVOKE ALL ON public.vajra_gateway_schema_ready FROM PUBLIC;
GRANT SELECT ON public.vajra_gateway_schema_ready TO app_runtime;
COMMIT;
