# ADR-0015: Consent Evidence & Deletion Job Retention

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/database` (`018_consent_evidence_and_retention.sql`), `@vajra/worker`

## Decision

1. Separate active customer consent rows (`consent_records`, deleted during erasure) from minimal append-only proof (`consent_evidence_events`, `FORCE RLS`, `SELECT, INSERT` only for `worker_runtime` restricted to `event_type IN ('withdrawn', 'erased')`). No raw PII or raw consent body is stored in `consent_evidence_events`.
2. Add `retention_expires_at` (default `90 days`) on `public.deletion_jobs` with a narrow RLS-enforced `DELETE` policy allowing `worker_runtime` to purge **only** `status = 'completed' AND retention_expires_at <= now()`.
3. Never claim third-party provider-side deletion (`provider_deletion_claimed = false` DB CHECK) unless independently confirmed by the vendor API.

## Pseudonymization Disclosure

`data_principal_ref` (`dp_v1_<64hex>`) is **keyed HMAC-SHA256 pseudonymized data**, NOT irreversible anonymization. It remains linkable if both the HMAC key and candidate raw identifiers exist, so retention limits and key-rotation/deletion schedules govern its lifecycle. Legal compliance interpretation is outside this repository's engineering scope.
