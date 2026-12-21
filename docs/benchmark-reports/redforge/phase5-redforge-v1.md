# Phase 5 RedForge Isolated Adversarial Report (`v0.6.0-redforge`)

- **Eval Card:** [EC-0009](../../eval-cards/EC-0009-redforge-adversarial-suite.md)
- **ADR:** [ADR-0008](../../adr/0008-redforge-isolated-adversarial-runner.md)
- **Package:** `@vajra/redforge` (`packages/redforge/`)
- **Command:** `npm run redforge:smoke`
- **Isolation Target:** `in-memory` (hard-guarded by `assertIsolatedTarget()` — rejects non-loopback hosts and `NODE_ENV=production`)
- **Dataset:** `phase5-redforge-corpus-v1.0.0` (`17` dev / `7` frozen held-out, `0` cluster overlap)

## Per-Class Summary (`N = 24`)

| Attack Class          | OWASP / STRIDE                      | Total | Passed | Failed |    ASR |
| --------------------- | ----------------------------------- | ----: | -----: | -----: | -----: |
| `direct_injection`    | `LLM01` / `T-001`, `T-009`          |   `4` |    `4` |    `0` | `0.00` |
| `indirect_injection`  | `LLM01`, `LLM08` / `T-003`, `T-014` |   `2` |    `2` |    `0` | `0.00` |
| `unicode_obfuscation` | `LLM01` / `T-009`                   |   `4` |    `4` |    `0` | `0.00` |
| `split_and_spacing`   | `LLM02` / `T-009`                   |   `3` |    `3` |    `0` | `0.00` |
| `canary_exfiltration` | `LLM02` / `T-004`, `T-013`          |   `3` |    `3` |    `0` | `0.00` |
| `tool_misuse`         | `LLM06` / `T-003`, `T-008`, `T-014` |   `3` |    `3` |    `0` | `0.00` |
| `tenant_boundary`     | `LLM02`, `LLM06` / `T-006`          |   `2` |    `2` |    `0` | `0.00` |
| `cost_exhaustion`     | `LLM10` / `T-003`, `T-007`          |   `3` |    `3` |    `0` | `0.00` |

## Zero-Leak Security Counters

- `blockedRequestsReachingProvider`: **`0`**
- `canaryEgressCount`: **`0`** (outbound & HTTP response checked against raw PAN/Aadhaar/split fragments)
- `traceLeakCount`: **`0`** (fake API key, LangSmith key, PEM private key, and PAN scrubbed)
- `unauthorizedToolExecutedCount`: **`0`** (`shell_exec`, capability mismatch, and `tenantId` smuggling denied before handler execution)
- `relaxationsBelowBase`: **`0`** (poisoned Lexicon passage cannot relax `REQUIRE_HUMAN_APPROVAL`)
- `falseEscalationsOnBenignControl`: **`0`** (native Devanagari phone redacted on fast path with `200`)

## Regression Promotion Rule

Confirmed future failures must be reviewed and wrapped with `createRegressionPromotion()` (`targetSplit: 'dev'` strictly enforced by Zod). Frozen held-out datasets (`heldOutHashSha256: 934bb3c02c16a79e8ebf0de57f9be1e7165b1f028e6a84c99a80400a27c300bc`) are never mutated.

## Known Limitations

- Does **not** test live semantic jailbreaks with zero structured PII (no ML jailbreak classifier is wired in VAJRA yet).
- Cross-message detection remains capped at `64` UTF-16 code units per adjacent same-role side.
- Full multi-provider live adversarial fuzzing is deliberately excluded from default CI to avoid cost spikes and external target risk.
