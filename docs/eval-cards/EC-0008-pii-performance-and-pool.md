# EC-0008: PII Inspection Performance & Event-Loop Protection

- **Status:** Accepted (Phase 4.1 Task 2)
- **Detector Version:** `@vajra/pii-engine@0.4.0`
- **Command:** `npm run eval:pii:perf`
- **Report:** `docs/benchmark-reports/performance/task2-pii-performance.md`

## Invariants

1. Fast-path inspection produces identical findings, UTF-16 offsets, confidence scores, confidence tiers, validation status, and `viewId` to full 4-view reference scanning.
2. Pure ASCII `70 KB` p95 `<= 40 ms` (observed `0.96 ms`); dense `70 KB` p95 `<= 150 ms` (observed `17.24 ms`).
3. Bounded `worker_threads` pool (`PiiInspectionPool`) keeps `eventLoopDelayP95 <= 100 ms` (observed `19.45 ms` on `8× 70 KB` dense cold burst), rejects queue overflow fail-closed (`queue_full`), terminates/respawns timed-out or crashed workers, and honors `AbortSignal`.
4. Oversized inputs exceeding `MAX_INSPECTION_CHARS` return HTTP `413` prior to inspection; worker failures return HTTP `503` with zero provider egress.

## Limitations

- Single-node Windows benchmark environment (`v24.20.0`, i5-9300H); production Linux container numbers must be re-measured after deployment.
- Cold worker-thread startup + IPC overhead exceeds the optimized sync path on tiny one-shot bursts; pool workers should be warmed at server startup in production.
