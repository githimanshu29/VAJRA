-- VAJRA Phase 7+ Governance Admin API: Dedicated least-privilege role for managing
-- tenant-scoped `provider_policies` and `applications.allowed_purposes`.
-- Executed as DB admin. `app_runtime` remains strictly SELECT-only on both tables.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'governance_admin') THEN
    CREATE ROLE governance_admin NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO governance_admin;
