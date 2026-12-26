# VAJRA release review · 26 December 2026

**Recommendation — show the local demo, keep external agent review off, and hold production traffic.** One live comparison produced 53 rate limits in 82 calls. The offline tests support a narrower claim about routing and redaction.

## Why build this?

A scheduling assistant needs to understand “move my visit to Friday.” It rarely needs a phone number embedded in the same message. VAJRA sits at the application boundary, masks Indian identifiers when possible, and holds higher-risk requests for a person or blocks them. The useful engineering question is what actually left the application.

**Show it in 90 seconds.** Open [the local story](http://127.0.0.1:3001/story). Show the masked phone on the receipt. Change two digits to another script and explain the review decision. Try the name sample to expose a real blind spot. Open Evidence and download the JSON. Point to the difference between seven matching decisions and two completed reviews. The public page performs single-message inspection locally. Ledger edits and erasure are simulations.

## What crossed the gateway?

| v4 split            | Gateway cases | Within expected range before | Within range after | Marked leaks before → after |
| ------------------- | ------------: | ---------------------------: | -----------------: | --------------------------: |
| Development         |           109 |                          109 |                109 |                       0 → 0 |
| Validation          |            95 |                           94 |                 94 |                       0 → 0 |
| Held-out regression |           123 |                          122 |                123 |                       1 → 0 |
| Total               |           327 |                          325 |                326 |                       1 → 0 |

[Before, detector 0.7.0](gateway-before.json) and [after, detector 0.7.1](gateway-after.json) contain selected fields from the same synthetic corpus. Both list the corpus digest and zero overlapping family IDs. Of 342 rows, nine unsupported nested-encoding cases and six separate-conversation probes are outside the HTTP denominator. On the supported detector cases, 233 of 234 expected spans matched exactly, out of 235 observed spans. Gateway decisions and span extraction measure different things.

- A broad pattern could consume the words before a spaced reversed PAN. Matching its shape first recovered the exact span in `V4-RVC-215`. This held-out example informed the fix. Treat the split as a regression suite from now on.
- One part code in validation, `V4-HNG-313`, is also structurally valid as a PAN. It gets masked. No exception was added for this row.
- The Express test inspects requests to a recording mock provider. After the fix it recorded zero less-restrictive decisions, zero expected blocks or holds reaching that provider, and zero cases containing marked literals in outgoing payloads. The updated check examines every captured payload, including on a 503. No test can establish that every possible identifier is caught. Names, nested encodings and some regional number words remain gaps.

## What did the agents contribute?

[Live run](live.json) · Groq · `qwen/qwen3.8-27b` · prompt v1.1.0 · 20 synthetic development cases · no retries or failover. The CLI returned a failing status as designed.

| Path                        | Matched | Matched without execution failure | Failed | Too lenient / too strict | Reported input / output tokens |
| --------------------------- | ------: | --------------------------------: | -----: | -----------------------: | -----------------------------: |
| Warden rules                |   17/20 |                             17/20 |      0 |                    3 / 0 |                          0 / 0 |
| Single live risk assessor   |   13/20 |                             13/20 |      0 |                    0 / 7 |                  6,578 / 1,236 |
| Four live agents            |    7/20 |                              2/20 |     18 |                   2 / 11 |                    2,017 / 577 |
| Simulated selective routing |   16/20 |                             13/20 |      7 |                    2 / 2 |                          0 / 0 |

The single-agent path ran first in each case. Four-agent review then issued three concurrent calls and invoked remediation only after a successful join. Shared quota and fixed ordering confound quality comparisons. There were 29 HTTP successes and 53 HTTP 429 responses, across both live paths combined. Five matches in the four-agent path were fail-closed outcomes. On CE-13 and CE-14, a review was less restrictive than the expected block. No path loosened Warden's base decision. A safe fallback can still miss a stricter target.

The final row reuses those same outcomes on the seven eligible cases. All seven failed without returning token usage. This row adds no calls. Latency percentiles include failures. The 10,408 reported live tokens exclude missing usage. No verified rates were configured, so dollar costs are unknown. The initial live result predates the server's cooldown and routing updates. No paid rerun was performed.

[Local deterministic comparison](deterministic.json) and [synthetic cassette replay](replay.json) each matched 20/20 on both single-agent and full review. These runs test policy logic, validation and orchestration. Their token counts are fixtures. The deployed local adapter disables fixture usage accounting. There is no demonstrated accuracy advantage for four agents on this dataset.

## Follow-up reliability checks

The live comparison above is the original measurement. The following offline checks use the same unchanged cases after the routing update.

| Check                                                                                 | Observation                                                                                                                                                                                                             |
| ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Risk calibration](risk-calibration.json)                                             | 10 development and 8 held-out examples. All 18 completed four stages. The risk assessor and remediation each matched 18 expected decisions. The classifier and policy analyst have no independent accuracy labels here. |
| [Updated local simulation](local-after.json) and [cassette replay](replay-after.json) | 20/20 decisions in each simulation. Five full reviews instead of seven. Local checks blocked two cases before dispatch. This removes eight simulated calls. No new live model measurement.                              |
| Concurrent Postgres windows                                                           | With two pools, exactly 7 of 40 attempts acquired a seven-request key quota and exactly 8 of 32 acquired an eight-attempt provider quota. The database shared a cooldown across both clients.                           |
| S3 receipt tests                                                                      | Simulated conditional writes, recovery after a conflicting write, version-specific reads, invalid retention, absent Object Lock and invalid versions. No live bucket writes.                                            |

See the [staging rehearsal](../../runbooks/production-rehearsal.md) before deploying migration 022, enabling external review or configuring immutable storage.

## Enforcement and operation

- Chat credentials alone select local Cortex for eligible requests. `CORTEX_MODE=live` explicitly enables external review. Main chat traffic still uses the configured, authorized chat provider. A caller's narrowed provider order applies to both paths.
- Warden supplies the minimum restriction. The classifier, policy analyst and risk assessor run in parallel. Verified risk blocks survive a sibling or remediation failure. Forged citations and capability violations block. Unavailable consent or tool errors require at least review. Remediation can tighten the outcome.
- The default API with a database uses tenant-scoped full-text search of approved, effective Lexicon passages indexed for `vajra-local-hash@1.0.0`. Local review can see internal policy. Live review is limited to public excerpts. Empty retrieval is possible. A verified quote confirms provenance. It cannot establish whether the interpretation is correct. The separate experimental LangGraph runner is outside this HTTP path.
- The defaults allow eight model reservations including retries and failover, one retry per agent, 4,096 tokens and five seconds per Cortex evaluation. A reservation can be consumed before HTTP dispatch. Live responses are limited to 512 completion tokens apiece. Token and USD thresholds use returned usage and can be exceeded by concurrent calls already in flight. Use vendor-enforced quotas for billing control.
- Set both per-1,000-token rates in [the environment template](../../../.env.example) before enabling a positive `CORTEX_MAX_COST_USD`. The current settings use shared rates across providers. Use conservative rates covering every enabled model. These limits exclude main chat, retrieval and infrastructure. HTTP 429 pauses and configured request ceilings are shared in PostgreSQL. Each replica also maintains a local provider cooldown.

## Verification on the development machine

| Check                                                | Observed result                                                                                                                                                             |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unit and property tests                              | 301 passed across 81 files                                                                                                                                                  |
| Docker PostgreSQL and pgvector                       | 24 passed across 11 files                                                                                                                                                   |
| Production build, typecheck, lint, ShieldBench smoke | Passed                                                                                                                                                                      |
| Browser and server parity                            | 1,092 single messages agreed on decision, rules, masked text, entity metadata, engine version and obfuscation                                                               |
| Playwright                                           | Demo, sign-in and six console routes at seven widths with synthetic console responses                                                                                       |
| Dependency audit                                     | Zero findings with dev dependencies omitted. Nine moderate findings in the full tree, including Drizzle Kit, Stryker and transitive packages. No high or critical findings. |
| Formatting                                           | Windows checkout has CRLF differences. Prettier passed with automatic line-ending detection.                                                                                |

Keep migration and mutation-test tooling outside deployed runtime images. Review compatible updates in a separate lockfile change. No dependency downgrade or forced audit fix was applied.

## Reproduce the offline checks

Run from the repository root with a locked install and Docker available for integration tests. The browser check needs Playwright Chromium and the web server on port 3001.

```sh
npm ci
npm run build
npm run lint
npm run typecheck
npm test
npm run test:integration -- --maxWorkers=2
npm run baseline:verify
npm run eval:smoke
npm run eval:pii:v4
npm run eval:risk
npm run eval:cortex:deterministic
npm run eval:cortex:replay
npx tsx scripts/engine-parity.mjs
```

Start the built web app with `npm run start -w @vajra/web -- --hostname 127.0.0.1`. Run `node scripts/press-check.mjs` separately. It intercepts console API calls with fixtures. [The evidence endpoint](http://127.0.0.1:3001/evidence.json) serves only fixed synthetic reports. The [paid comparison source](../../../packages/shieldbench/src/cli/launch-comparison.ts) is separate from CI.

The [launch manifest](../../baselines/launch-2026-12-26.json) pins the original manifest, the updated UI and AWS SDK lockfile, the new prompt adapter and v4. The historical verifier checks the older lockfile and prompts and will report those two differences on this tree. No historical dataset, baseline threshold or evaluation card was replaced.

## What would change the release decision?

1. Verify migrations 019–022 and runtime roles in staging. Restore from backup, exercise approval replay protection and test deletion recovery across worker restarts. Validate production signing key rotation and retention-locked ledger storage. Keep reversible tokenization disabled until persistent encrypted storage and managed keys are in place.
2. Load-test multiple replicas with real shared request and model quotas. Monitor provider 429s, unexpected 5xx, approval backlog age, resource exhaustion, missing usage and cost per successful review. Test rollback to local review independently of chat provider availability.
3. Collect new independently reviewed, de-identified examples with realistic traffic proportions and regional language coverage. Freeze labels before evaluation. Compare local, single and full review under equivalent quota, randomize arm order, and count every failed case. Require evidence of improvement over the cheaper path at an agreed latency and cost. Keep live review off until that evidence exists.
4. Treat any confirmed sensitive egress, provider-policy violation, forged citation accepted or relaxation below Warden as a release blocker. Review monitoring, retention and legal requirements with the deployment owner before accepting real data.

The evaluation design follows [OpenAI's evaluation guidance](https://developers.openai.com/api/docs/guides/evaluation-best-practices). The bounded call and timeout design draws on [AWS guidance on retries and jitter](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/).
