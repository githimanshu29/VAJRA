-- VAJRA Phase 1 Hardening:
-- 1. Enforce explicit rotation grace period (rotation_expires_at) for rotating API keys.
-- 2. Store SHA-256 request_hash fingerprint on processing_requests for idempotent replay vs 409 conflict.
-- Execute as migration_owner.

ALTER TABLE public.api_keys
  ADD COLUMN IF NOT EXISTS rotation_expires_at timestamptz;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'api_keys_rotating_requires_expiry_chk'
  ) THEN
    ALTER TABLE public.api_keys
      ADD CONSTRAINT api_keys_rotating_requires_expiry_chk
      CHECK (status <> 'rotating' OR rotation_expires_at IS NOT NULL);
  END IF;
END
$$;

ALTER TABLE public.processing_requests
  ADD COLUMN IF NOT EXISTS request_hash text;

GRANT SELECT (rotation_expires_at) ON public.api_keys TO auth_lookup;
