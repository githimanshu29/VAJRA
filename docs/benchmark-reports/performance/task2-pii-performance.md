# Phase 4.1 Task 2 — PII Inspection Performance & Event-Loop Protection

- **Environment:** Node `v24.20.0`, `win32`/`x64`, `Intel(R) Core(TM) i5-9300H CPU @ 2.40GHz` (`8` logical cores)
- **Detector Version:** `@vajra/pii-engine@0.4.0`
- **Eval Script:** `npm run eval:pii:perf` ([benchmark-pii-perf.ts](../../../packages/shieldbench/src/cli/benchmark-pii-perf.ts))
- **Methodology:** Synthetic inputs (`1 KB`, `10 KB`, `70 KB`, `100 KB`, dense PII, adversarial zero-width, Devanagari, `200` short messages), cold first call + warm percentile runs, plus `8×` concurrent `70 KB` dense PII `monitorEventLoopDelay` (`resolution: 5 ms`).

## Root Causes Identified by Profiling

1. `buildInspectionViews()` allocated `4 × N` `OriginalSpan` objects (`~280,000` objects per `70 KB` scan), ran `.normalize('NFKC')` per code point on pure ASCII, and iterated with `for...of`.
2. `runDetectorsOnView()` recompiled all `8` regexes on every view of every message and ran all detectors even when a view lacked `@` or ASCII digits.
3. `resolveOverlaps()` used $O(M^2)$ `accepted.some(...)` checks (`~15,200` candidates on `70 KB` dense PII).
4. `hasSuspiciousZeroWidthOrBidi()` allocated `Array.from(text)` on every request.
5. No configurable `MAX_INSPECTION_CHARS` limit or bounded `worker_threads` pool existed.

## Changes Implemented

- Single-pass UTF-16 `scanStringFlags()` + `buildCompactInspectionViews()` (identity zero-allocation `raw` view; skips duplicate views identical to `raw`/`nfkc`/`zero_width_stripped`).
- Precompiled module-level regexes with `lastIndex = 0` reset and O(N) ASCII-digit / `@` skip guards.
- 64-unit bucketed interval check in `resolveOverlaps()` ($O(M \log M)$ total, identical tie-breaking and sorted output).
- Zero-allocation `hasSuspiciousZeroWidthOrBidi()` and fast ASCII-preserving `buildNfkcView()` (preserving canonical composition such as `e\u0301` → `é`).
- Configurable `MAX_INSPECTION_CHARS` (default `120_000`) returning HTTP `413` from Sentinel before inspection.
- Bounded `PiiInspectionPool` (`node:worker_threads`, `{ execArgv: [] }`): fixed concurrency, bounded queue (`queue_full` backpressure), per-task timeout with terminate + respawn, crash recovery, `AbortSignal` cancellation, zero raw PII logging, and fail-closed HTTP `503` in Sentinel across input, egress re-scan, and output DLP.

## Before vs After Results

| Scenario                  |  Before p50 |  After p50 |  Before p95 |  After p95 | Speedup (p95) |
| ------------------------- | ----------: | ---------: | ----------: | ---------: | ------------: |
| `1kb_ascii_clean`         |   `1.12 ms` |  `0.02 ms` |   `3.00 ms` |  `0.04 ms` |       **75×** |
| `10kb_ascii_clean`        |   `9.62 ms` |  `0.08 ms` |  `14.12 ms` |  `0.14 ms` |      **101×** |
| `70kb_ascii_clean`        |  `66.67 ms` |  `0.54 ms` |  `94.81 ms` |  `0.96 ms` |       **99×** |
| `100kb_ascii_max`         |  `93.83 ms` |  `0.80 ms` | `143.98 ms` |  `0.99 ms` |      **145×** |
| `70kb_dense_pii`          | `209.42 ms` | `11.70 ms` | `376.50 ms` | `17.24 ms` |       **22×** |
| `70kb_adversarial_zw`     | `164.73 ms` | `28.70 ms` | `290.57 ms` | `38.33 ms` |      **7.6×** |
| `70kb_unicode_devanagari` |  `60.01 ms` |  `7.09 ms` |  `76.32 ms` | `17.21 ms` |      **4.4×** |
| `200_short_messages`      |  `43.51 ms` |  `3.58 ms` |  `48.53 ms` |  `8.32 ms` |      **5.8×** |

### Concurrent `8 × 70 KB` Dense PII (`monitorEventLoopDelay`)

| Execution Mode                |   Total Time |    Throughput | Event-Loop Delay p95 | Max Queue | Timeout Rate |
| ----------------------------- | -----------: | ------------: | -------------------: | --------: | -----------: |
| Before (sync main thread)     | `1441.61 ms` |  `5.55 req/s` |         `1413.48 ms` |       N/A |          N/A |
| After (sync main thread)      |  `132.15 ms` | `60.54 req/s` |            `5.01 ms` |       N/A |          N/A |
| After (`PiiInspectionPool=2`) |  `584.64 ms` | `13.68 req/s` |           `19.45 ms` |       `6` |          `0` |

**Honest engineering note:** Because the `PiiInspectionPool` benchmark included cold worker-thread initialization inside the measured burst (`584.64 ms`), its one-shot throughput (`13.68 req/s`) is lower than the optimized synchronous fast path (`60.54 req/s`) due to cold spawn + structured-clone IPC overhead. Its value is event-loop isolation under adversarial/sustained multi-core traffic, hard timeout termination, and bounded-queue fail-closed backpressure. Memory RSS after benchmark: `247.48 MB`.

## Equivalence Verification

- `npm run eval:pii` passed (`v1`, `v2`, `v3` `baselineGate.passed = true`).
- `perf-and-pool.test.ts` verified identical findings/offsets/confidence/viewId against the full 4-view reference scanner across ASCII, Devanagari, fullwidth, combining `e\u0301`, NBSP, zero-width, Cyrillic homoglyphs, bidi controls, and emoji surrogate pairs.
- Regression gates enforced by `npm run eval:pii:perf`: `70kb_dense_pii p95 <= 150 ms`, `70kb_ascii_clean p95 <= 40 ms`, `pool eventLoopDelayP95 <= 100 ms`, `timeoutRate == 0`.
