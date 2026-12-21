# Toxiproxy Chaos Scenarios (Phase 7)

Run locally with the optional compose profile:

```powershell
docker compose -f infra/compose/docker-compose.yml --profile chaos up -d
```

Toxiproxy control API listens on `127.0.0.1:8474`; route `DATABASE_URL` through `127.0.0.1:5433` → `postgres:5432`.

| Scenario                 | Toxic Injection                                           | Expected Fail-Closed Behavior                                                                 |
| ------------------------ | --------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| High DB latency          | `latency` `2000ms` jitter `500ms`                         | Request times out cleanly (`503 persistence_unavailable`), zero unlogged egress               |
| DB connection reset      | `reset_peer` during `beginChatRequest` / `recordDecision` | Returns `503 persistence_unavailable`, zero provider calls                                    |
| Downstream LLM outage    | `timeout` or upstream `429`/`5xx`                         | Failover strictly within `provider_policies.allowed_fallback_providers`, else `503`           |
| Partial deletion failure | Inject Vault mapping delete failure                       | Job transitions to `partial`, retry skips completed steps, `dead_letter` after `max_attempts` |
| Worker crash/restart     | Kill worker mid-job, restart `pg-boss`                    | Singleton key prevents double execution; completed job replay is a strict no-op               |
