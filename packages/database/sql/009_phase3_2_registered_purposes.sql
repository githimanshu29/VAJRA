-- VAJRA Phase 3.2 (Task 7): Registered processing purposes per application.
-- Executed as migration_owner.
-- Binds caller-supplied metadata.purpose to an explicit per-application allowlist.
-- Default '{}' fails closed for any supplied metadata.purpose until explicitly configured.
-- Migration 006 keeps public.applications SELECT-only for app_runtime, so runtime code
-- cannot self-register purposes.

ALTER TABLE public.applications
  ADD COLUMN IF NOT EXISTS allowed_purposes text[] NOT NULL DEFAULT '{}'::text[];

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'applications_allowed_purposes_valid_chk'
  ) THEN
    ALTER TABLE public.applications
      ADD CONSTRAINT applications_allowed_purposes_valid_chk
      CHECK (
        array_position(allowed_purposes, NULL) IS NULL
        AND array_position(allowed_purposes, '') IS NULL
      );
  END IF;
END
$$;

GRANT SELECT (allowed_purposes) ON public.applications TO auth_lookup;
