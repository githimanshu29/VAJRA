# Runbook: Downstream LLM Provider Failover & Outage

## Trigger

Elevated `vajra_provider_failures_total`, `llm_provider_failover` Pino warnings, or `503 provider_unavailable` responses.

## Safety Checks

1. **Never relax `public.provider_policies` blindly** to route tenant data to unapproved vendors.
2. Confirm `GET /v1/providers` shows expected cooldown state (`available` vs `cooldown`) without exposing secrets.
3. Inspect `audit_events.metadata.providerExecution` (`requestedProvider`, `selectedProvider`, `actualProvider`, `fallbackUsed`, `providerPolicyVersion`) to confirm fallback stayed strictly inside `allowed_fallback_providers`.

## Remediation

- **HTTP `429` burst:** confirm provider quota tier, tune `LLM_FAILOVER_COOLDOWN_MS`, or pace batch evaluation jobs (`--delay-ms=4000`).
- **HTTP `401`/`403` upstream:** rotate provider API key in secret manager (never commit to `.env.example` or repo).
- **HTTP `404` model retired:** verify supported vendor model list and update `GROQ_MODEL` / `GEMINI_MODEL` cleanly.
