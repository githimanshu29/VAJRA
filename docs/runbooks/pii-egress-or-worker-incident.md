# Runbook: Egress Verification Block or PII Worker Pool Incident

## Trigger

- Any `egress_verification_failed_closed` log (`ruleIds: ["VAJRA-P3-EGRESS-VERIFY-001"]`), OR
- Elevated `503 inspection_unavailable` (worker pool queue saturated or timed out), OR
- Any `413 payload_too_large` spike from `MAX_INSPECTION_CHARS`.

## Immediate Actions

1. Confirm **zero outbound provider egress** occurred for the blocked `requestId` / `traceId` (`audit_events` + provider logs).
2. **Never bypass or disable the mandatory egress re-scan** or worker-pool fail-closed check to restore availability.
3. For `egress_verification_failed_closed`: inspect only `entityTypes`, `failedMessageCount`, and `hasObfuscationWithFinding` in logs (never retrieve raw prompts). Reproduce synthetically and add a regression case to the next `dev` corpus version.
4. For `inspection_unavailable`: inspect `PII_WORKER_POOL_SIZE`, `PII_WORKER_QUEUE_SIZE`, `PII_WORKER_TIMEOUT_MS`, CPU saturation, and run `npm run eval:pii:perf` to verify no regex/normalization regression.
5. Verify Pino logs, OTel spans, and Sentry events remain free of raw PII and tokens.
