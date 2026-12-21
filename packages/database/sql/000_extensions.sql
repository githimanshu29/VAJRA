-- VAJRA Phase 1: Extension bootstrap (run by DB admin / superuser or Neon extension console).
-- Kept separate from migration_owner DDL so migration_owner remains NOSUPERUSER.
CREATE EXTENSION IF NOT EXISTS vector;
