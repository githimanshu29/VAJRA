# Build order and screen contracts

## 1. Prove the interaction before styling

Inspect `scripts/build-browser-engine.mjs`, `apps/web/src/lib/samples.ts`, and the result type emitted by `npm run build:engine`. One public sample uses one message and the default purpose `kyc_support`. It runs the real browser inspection, local policy and masking logic. It does not run the whole Sentinel pipeline. Never fabricate a provider reply, approval ID, ledger write or network duration on this page.

| On /story                       | Visible action           | Expected browser decision for the current samples | Follow-up                                                                        |
| ------------------------------- | ------------------------ | ------------------------------------------------- | -------------------------------------------------------------------------------- |
| Appointment with ९८७६५४३२१०     | Read the masked sentence | ALLOW_REDACTED                                    | Highlight the editable digits. Replace the token with ink in the visible output. |
| Same digits rendered ९८७65४३२१० | Change two digits        | REQUIRE_HUMAN_APPROVAL                            | Identify the mixed scripts. Withhold output.                                     |
| Same visit, Aadhaar added       | Try an Aadhaar number    | BLOCK                                             | Stop the message. Do not present a masked string as an eligible output.          |
| Same visit, fictional name only | Try a name               | ALLOW_UNMODIFIED                                  | Acknowledge the missed name. Offer another sample or a reset.                    |

Source every verdict from the engine. Revalidate example-specific explanations whenever the detector changes. For arbitrary text, describe the result without claiming complete detection. If inspection fails, show an unavailable state and keep the output empty.

## 2. Compose the public story

Use `app/(public)/story/page.tsx` to load the server-side snapshot. Keep `/` pointing to `/story`. The components in `components/story` own the public experiment. Paths here are relative to `apps/web/src`.

- **Try a message.** Make edits deliberate. The editor asks for fictional details. Keep custom text in memory only. The “View rules” disclosure contains engine version, exact rule IDs and finding tiers. Give the decision a polite live region.
- **Blind spots.** Load the selected counterexample in the very same editor. A visitor who has seen a success should also see a miss.
- **Evidence.** Compare the same three arms by accuracy, p95 latency and tokens. Use a common scale per metric, a genuine zero, a visible denominator and readable text values. Keep source metadata in `lib/benchmarks-data.ts`. Agents can tighten a rule. They cannot loosen it.
- **Ledger.** Let the visitor change one outcome in a six-entry synthetic chain. Show the first mismatch and affected entries. Restoration must recompute the hashes. Clearly separate this simulation from authenticated verification.
- **Erasure.** Walk the six internal stages, keep external deletion unconfirmed throughout, and end at the console. No public action should mutate real data.

## 3. Establish the console

Read `docs/adr/0013-dashboard-bff-auth-rbac-and-csrf.md`, `lib/auth.ts`, `lib/ui-types.ts`, and the corresponding handlers in `app/api`. Keep role enforcement on the server. Gate UI affordances using the same capabilities. Preserve server-only configuration, CSP, same-origin browser requests, session checks, CSRF and no-store responses. Never pass private text or grants through URLs, persistent browser storage or telemetry.

| Route       | Primary job                                | Contract and failure states                                                                                                                                                                                                                                                                      |
| ----------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| /login      | Enter a workspace                          | Use the existing credential fields and auth routes. Redirect signed-in visitors. Distinguish failure to verify a session from a signed-out session. Clear cached operator data on logout.                                                                                                        |
| /desk       | Understand a draft, then send deliberately | Keep the local preview separate from the live response. Only admins send. Keep purpose, provider, fallback, optional idempotency key and one-time grant. Clear stale results on edit. Read the inner HTTP status of DeskPipelineResponse, including 202. Keep request and decision IDs copyable. |
| /approvals  | Decide one held request                    | Reviewer or admin. Accept the requestId link or UUID input. Recent lookups are local history. The API has no tenant-wide queue. Show only returned metadata. Approve for a bounded time or confirm rejection. Keep expiry and one-time copy visible only while useful.                           |
| /ledger     | Inspect an event and verify records        | Separate event and audit cursors. Full hashes belong in details. Show verification scope, first violation, anchor count, signature checks and unavailable metrics honestly.                                                                                                                      |
| /deletions  | Find a job or start one deliberately       | Admin writes only. Confirm destructive work. Show current job, steps, attempts, errors and retry where allowed. Poll only queued/running work. Never mark the external copy deleted.                                                                                                             |
| /providers  | Understand permitted destinations          | Read-only. Distinguish loading, empty policy, error and cooldown. Show policy version, default and configured model.                                                                                                                                                                             |
| /benchmarks | Inspect evidence and limitations           | Use the committed snapshot. Include known gaps, held-out disclosure, small-sample caveat, RedForge breakdown, performance, dataset manifest and hash. Label missing files.                                                                                                                       |

## 4. Finish in workflow order

Test the request desk and approvals together. Then test the ledger and erasure as independent workflows. Finish with providers and benchmarks. For each route check an empty or unavailable response, a realistic populated response, and the longest identifier before adding visual detail. Run [the verification plan](VERIFY.md).
