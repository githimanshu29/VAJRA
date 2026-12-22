# ADR-0014: Ledger Durable Anchoring Lifecycle & Limitations

- **Status:** Accepted
- **Date:** 2026-12-22
- **Applies to:** `@vajra/ledger`, `@vajra/worker`, `@vajra/database`

## Decision

1. Add `createLocalFileWormAnchorSink()` (`O_EXCL`/`wx` exclusive write-once receipts) strictly for local durability tests — explicitly **not** independently administered retention-locked storage.
2. Add `assertProductionAnchorSink()` which **fails closed** in `staging`/`production` when configured with `in-memory-worm-dev` or `local-fs-worm-dev` (never silently falls back to in-memory).
3. Add `verifyAnchorContinuity()` to detect missing sequence gaps, overlaps, and duplicates across anchor batches.
4. Add `runTenantAnchorCycle()` for idempotent, retry-safe scheduled batch anchoring starting at `lastAnchoredSeq + 1` with lag reporting.

## Known Limitation

External anchoring detects tampering with **previously anchored history**. It does **not** prove events appended *between* anchor cycles by a compromised gateway are authentic, because internal hash-chain continuity remains valid until the next external anchor seals the batch.
