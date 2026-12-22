-- VAJRA Phase 7+ Hardening: Tighten `checkpoint_runtime` to USAGE + table DML only.
-- Executed as DB admin (forward migration — preserves immutable checksum of 012).
-- In PostgreSQL, a schema's owner implicitly retains CREATE even after REVOKE CREATE,
-- so ownership of `langgraph_checkpoint` moves to the bootstrap/admin role (`CURRENT_USER`).
-- Run `setupCortexCheckpointTables(adminPool)` during deployment; runtime checkpoints
-- only perform SELECT/INSERT/UPDATE/DELETE against the existing 4 tables.

ALTER SCHEMA langgraph_checkpoint OWNER TO CURRENT_USER;

REVOKE ALL ON SCHEMA langgraph_checkpoint FROM PUBLIC, app_runtime, worker_runtime, auth_lookup, checkpoint_runtime;
GRANT USAGE ON SCHEMA langgraph_checkpoint TO checkpoint_runtime;

DO $$
DECLARE
  tbl record;
BEGIN
  FOR tbl IN
    SELECT schemaname, tablename
    FROM pg_catalog.pg_tables
    WHERE schemaname = 'langgraph_checkpoint'
  LOOP
    EXECUTE format('ALTER TABLE %I.%I OWNER TO CURRENT_USER', tbl.schemaname, tbl.tablename);
    EXECUTE format(
      'REVOKE ALL ON TABLE %I.%I FROM PUBLIC, app_runtime, worker_runtime, auth_lookup, checkpoint_runtime',
      tbl.schemaname,
      tbl.tablename
    );
    EXECUTE format(
      'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I.%I TO checkpoint_runtime',
      tbl.schemaname,
      tbl.tablename
    );
  END LOOP;
END
$$;
