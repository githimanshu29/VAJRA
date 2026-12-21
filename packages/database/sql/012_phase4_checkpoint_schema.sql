-- VAJRA Phase 4 (Slice 4B): Dedicated isolated schema for LangGraph PostgresSaver checkpoints.
-- Executed as DB admin.
-- App-table RLS does NOT automatically protect LangGraph's internal tables (`checkpoints`,
-- `checkpoint_blobs`, `checkpoint_writes`, `checkpoint_migrations`). Isolating them in
-- `langgraph_checkpoint` owned solely by `checkpoint_runtime` prevents `app_runtime`,
-- `worker_runtime`, and `auth_lookup` from reading or modifying checkpoint state directly.

CREATE SCHEMA IF NOT EXISTS langgraph_checkpoint AUTHORIZATION checkpoint_runtime;

REVOKE ALL ON SCHEMA langgraph_checkpoint FROM PUBLIC;
REVOKE ALL ON SCHEMA langgraph_checkpoint FROM app_runtime;
REVOKE ALL ON SCHEMA langgraph_checkpoint FROM worker_runtime;
REVOKE ALL ON SCHEMA langgraph_checkpoint FROM auth_lookup;
GRANT USAGE, CREATE ON SCHEMA langgraph_checkpoint TO checkpoint_runtime;
