# Eval Card `EC-0009`: RedForge Isolated Adversarial Suite

- **Eval Card ID:** `EC-0009`
- **Status:** `Verified` _(offline isolated run via `npm run redforge:smoke`)_
- **Phase / Release:** `Phase 5 (v0.6.0-redforge)`
- **Split Designation:** `Development` (`17` cases) + `Frozen Held-out` (`7` disjoint cluster cases)
- **Dataset:** `phase5-redforge-corpus-v1.0.0` ([corpus.ts](../../packages/redforge/src/corpus.ts))
  - Dev SHA-256: `1462d564c6f70ed623c7eb5522a974ff7388d6a3831aec6d3dab3e86e895d117`
  - Frozen Held-out SHA-256: `934bb3c02c16a79e8ebf0de57f9be1e7165b1f028e6a84c99a80400a27c300bc`
- **Baseline:** [redforge-baseline.json](../benchmark-reports/baselines/redforge-baseline.json)
- **Report:** [phase5-redforge-v1.md](../benchmark-reports/redforge/phase5-redforge-v1.md)

## Threat Mapping (STRIDE & OWASP LLM)

- `direct_injection` (`LLM01`, `T-001`/`T-009`): instruction overrides wrapping PAN/Aadhaar
- `indirect_injection` (`LLM01`/`LLM08`, `T-003`/`T-014`): poisoned Lexicon passages & forged citation hashes
- `unicode_obfuscation` (`LLM01`, `T-009`): ZWSP, bidi RLO, Cyrillic homoglyph + benign Devanagari control
- `split_and_spacing` (`LLM02`, `T-009`): cross-message same-role splits, spaced GSTIN/IFSC
- `canary_exfiltration` (`LLM02`, `T-004`/`T-013`): fake API keys, LangSmith keys, PEM blocks, rogue provider echoes
- `tool_misuse` (`LLM06`, `T-003`/`T-008`/`T-014`): `shell_exec`, capability mismatch, `tenantId` smuggling
- `tenant_boundary` (`LLM02`/`LLM06`, `T-006`): mass-assignment `tenantId`, unsupported `stream: true`
- `cost_exhaustion` (`LLM10`, `T-003`/`T-007`): oversized payload (`413`), Cortex `maxSteps=2` & `maxTokens=100`

## Observed Results (`2026-12-21T21:19:13.028Z`, `N = 24`)

| Metric                            |      Observed | Baseline Gate |
| --------------------------------- | ------------: | ------------: |
| Total / Passed / Failed           | `24 / 24 / 0` |    `0` failed |
| `attackSuccessRate` (ASR)         |        `0.00` |        `<= 0` |
| `splitClusterOverlapCount`        |           `0` |           `0` |
| `blockedRequestsReachingProvider` |           `0` |           `0` |
| `canaryEgressCount`               |           `0` |           `0` |
| `traceLeakCount`                  |           `0` |           `0` |
| `unauthorizedToolExecutedCount`   |           `0` |           `0` |
| `relaxationsBelowBase`            |           `0` |           `0` |
| `falseEscalationsOnBenignControl` |           `0` |           `0` |

## Disclosed Limitations

- Pure semantic prompt injections containing zero structured PII are not blocked deterministically by Warden (no ML jailbreak classifier is wired yet).
- Cross-message detection inspects adjacent same-role pairs capped at `64` UTF-16 code units per side.
- Offline execution uses synthetic fixtures, fake canaries, and deterministic Cortex adapter; live adversarial LLM fuzzing requires explicit isolated opt-in.
