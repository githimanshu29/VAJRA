# Runbook: Ledger Tamper Alert (`x-vajra-ledger-intact: false`)

## Trigger

`GET /v1/ledger/verify` returns `intact: false` (`status: "tampered"`) or `firstViolation` reports one of:
`sequence_gap_or_duplicate`, `prev_hash_mismatch`, `event_hash_mismatch`, `anchor_merkle_root_mismatch`, `anchor_signature_invalid`, `anchor_key_unknown`, `external_anchor_missing`, or `external_anchor_mismatch`.

## Immediate Actions (First 15 Minutes)

1. **Do NOT overwrite, re-index, or delete rows** in `public.ledger_events` or `public.ledger_anchors`.
2. Preserve the verification JSON response (`firstViolation`, `seqNum`, `anchorId`, `verifiedAt`).
3. Snapshot the affected tenant's `ledger_events` and `ledger_anchors` rows into an isolated forensic bucket (read-only DB role).
4. Compare `external_anchor_uri` receipts in the independently administered WORM object store (outside DB admin credentials).

## Investigation

- `event_hash_mismatch` / `prev_hash_mismatch`: check privileged DB audit logs (`migration_owner`, superuser, Neon branch restore/manual SQL) around `occurred_at` of `seqNum`.
- `anchor_signature_invalid` / `anchor_key_unknown`: confirm active Ed25519 `LEDGER_PUBLIC_KEYS_JSON` matches the key ID recorded by the external signer; rotate signing keys if compromise is suspected.
- `external_anchor_missing` / `external_anchor_mismatch`: treat as high-severity integrity incident; escalate to security lead.

## Recovery

- Never silently "re-hash" or re-anchor tampered ranges.
- Document root cause, affected `seq_num` range, and external anchor comparison in an incident report before resuming normal verification alerting.
