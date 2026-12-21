# ADR-0006: Signed, One-Time Approval Token and Client-Resubmission Resume Protocol

- **Status:** Accepted (Architecture Design — Implementation Deferred to Phase 4)
- **Date:** 2026-12-21
- **Phase:** Phase 3.2 (Governance Foundation) → Implemented in Phase 4 (`Cortex` + Approvals API)

## Context

When **Warden** evaluates a request as `REQUIRE_HUMAN_APPROVAL` (for example, `VAJRA-P2-OBFUSCATION-001` on genuine zero-width/bidi obfuscation paired with a finding, or `VAJRA-P0-REVIEW-001`), **Sentinel** persists `processing_requests` (`status = 'pending_approval'`, `http_status = 202`, `request_hash`, optional keyed `data_principal_ref`, and registered `purpose`) together with `security_decisions` and `audit_events`, then returns `202 PendingApprovalResponse` with zero provider egress.

Today there is **no resume protocol** to complete a `pending_approval` request after a human reviewer approves it. Two candidate architectures were evaluated:

1. **Server-side encrypted payload escrow:** persist the raw request payload encrypted in Postgres/Redis until a reviewer approves, then replay it internally.
2. **Signed, one-time approval token + client resubmission:** persist **no** raw request payload; issue a short-lived, cryptographically signed single-use token binding the approval to the exact canonical payload digest and request context, and require the client to resubmit the original payload with that token.

Storing even encrypted customer payloads in v1 significantly expands sensitive-data retention, KMS key-rotation scope, breach blast radius, and DSAR/DPDP erasure obligations before those operational workflows exist.

## Decision

Adopt **Option 2: signed, one-time approval token + client resubmission** for v1. **Do not implement server-side encrypted payload escrow in v1.**

### 1. Flow Overview

```text
Client                    Sentinel                         Approver UI / API            DB (FORCE RLS)
  |  POST /v1/chat/completions  |                                  |                          |
  |---------------------------->|  inspect -> Warden -> REVIEW     |                          |
  |                             |--------------------------------->| (persist pending_approval|
  |                             |  (no raw payload stored)         |  + request_hash only)    |
  |  202 PendingApprovalResponse|                                  |                          |
  |<----------------------------|                                  |                          |
  |                             |                                  |  GET privacy-safe preview|
  |                             |                                  |------------------------->|
  |                             |                                  |  POST approve (RBAC)     |
  |                             |                                  |  -> mint approval_grant  |
  |                             |                                  |  -> sign one-time token  |
  |  POST /v1/chat/completions  |                                  |                          |
  |  + X-VAJRA-Approval-Token   |                                  |                          |
  |---------------------------->|                                  |                          |
  |                             |  1. Re-auth API key + scope + purpose                       |
  |                             |  2. Verify signature, expiry, bindings, payload digest      |
  |                             |  3. Re-run PII inspection + deterministic Warden            |
  |                             |  4. Atomically consume nonce (UPDATE ... state='consumed')  |
  |                             |  5. Vault redact if actionable findings remain              |
  |                             |  6. Mandatory egress re-scan gate (fail closed 503)         |
  |                             |  7. Provider call + Output DLP                              |
  |  200 Completion (or error)  |                                  |                          |
  |<----------------------------|                                  |                          |
```

### 2. Privacy-Safe Approver Preview

Approvers **must never** receive unrestricted raw PII in the review API or UI. The preview payload derived from persisted metadata contains only:

- `tenantId`, `applicationId`, `requestId`, `decisionId`, `policyVersion`, `model`, registered `purpose`, and keyed `dataPrincipalRef` (`dp_v1_<64hex>`, never raw customer IDs).
- Detected finding summaries only: entity category, `confidenceTier` (`confirmed` / `probable` / `possible`), numeric `confidence`, `validationStatus`, `obfuscationDetected`, span counts/offsets, `ruleIds`, and `reasonCode`.
- Authorized **Lexicon** policy evidence (verified citations with `chunkId`, `versionId`, `sourceHash`, and verbatim policy excerpts — never customer content).
- Optional redacted/masked structural metadata preview only if explicitly enabled by tenant policy and verified free of actionable/obfuscated PII.

### 3. Bound Token Claims and Cryptography

- **Algorithm & Key Separation:** Use an asymmetric signature (preferred: **Ed25519** / EdDSA JWS with `kid` header for rotation so verifier instances need only public keys) or, if single-service symmetric signing is used temporarily, versioned HMAC-SHA256 verified via `timingSafeEqual`. The approval-signing key **must** use a dedicated key domain — separate from `PRINCIPAL_REF_SECRET`, Vault KMS keys, and API-key hashes.
- **Strict Zod-validated claims:**
  - `approvalId`: UUID of the `approval_grants` row.
  - `tenantId`: UUID bound to the owning tenant.
  - `applicationId`: UUID bound to the calling application.
  - `requestId`: UUID of the original `processing_requests` row (`status = 'pending_approval'`).
  - `decisionId`: UUID of the original `security_decisions` row (`final_decision = 'REQUIRE_HUMAN_APPROVAL'`).
  - `payloadDigest`: SHA-256 hex digest of the canonicalized request payload (must match both `processing_requests.request_hash` and the recomputed digest on resubmission).
  - `policyVersion`: exact Warden `policyVersion` active at review time (e.g., `phase2-deterministic-v0.2.0`).
  - `decisionVersion`: monotonically versioned identifier of the reviewed decision/policy snapshot (reject if superseded).
  - `approvedRuleIds`: exact list of `REQUIRE_HUMAN_APPROVAL` rule IDs reviewed by the human approver.
  - `approverId`: UUID of the authenticated tenant member holding approval RBAC (never an agent or API key).
  - `issuedAt`, `expiresAt`: short TTL (default 15 minutes, bounded maximum 1 hour; fail closed when `expiresAt <= now`).
  - `nonce`: cryptographically random ≥128-bit single-use value (`base64url`).
- **Canonical Digest Note (Implementation Prerequisite):** Existing `computeRequestFingerprint` in `@vajra/database` sorts keys via `String.prototype.localeCompare`, which can vary across locales for non-ASCII keys. Before Phase 4 binds signed tokens to it, replace sorting with locale-independent code-unit comparison (`a < b ? -1 : a > b ? 1 : 0`) or RFC 8785 (JCS) and version the digest format (e.g., `sha256-canon-v1`).

### 4. Nonce Storage & Atomic Replay Prevention

In-memory nonce tracking is insufficient across restarts or multiple instances. Phase 4 will add a tenant-isolated `approval_grants` table with `ENABLE` + `FORCE ROW LEVEL SECURITY` and composite foreign keys to `(tenant_id, request_id)` and `(tenant_id, decision_id)`:

- Columns (metadata only, zero raw payload, zero raw token): `id`, `tenant_id`, `application_id`, `request_id`, `decision_id`, `payload_digest`, `policy_version`, `decision_version`, `approved_rule_ids`, `approver_id`, `nonce_hash` (SHA-256 hex, unique per tenant), `state` (`issued | consumed | expired | revoked`), `expires_at`, `consumed_at`, `consumed_by_request_id`, `created_at`.
- **Single-use atomic transition** inside `withTenantTransaction` immediately before provider egress:
  - `UPDATE public.approval_grants SET state = 'consumed', consumed_at = now(), consumed_by_request_id = $newReqId WHERE tenant_id = $1 AND id = $2 AND nonce_hash = $3 AND state = 'issued' AND expires_at > now() RETURNING id;`
  - If `0` rows are updated, fail closed (`409 approval_token_replayed_or_invalid`) with zero provider calls.
- **Crash-after-consume:** if the process crashes after marking the grant `consumed` and before returning a provider response, the token remains spent (fail closed); it must **not** be re-enabled for automatic retry. A new review is required if the client needs to resend.
- **Audit linkage:** persist `approvalId`, `approverId`, `originalRequestId`, `originalDecisionId`, and `nonce_hash` (never the raw bearer approval token) in `audit_events` and `security_decisions`.

### 5. Mandatory Re-Verification on Resubmission

Clients resubmit the **exact original payload** to `POST /v1/chat/completions` with header `X-VAJRA-Approval-Token` (keeping a single gateway egress seam rather than duplicating middleware on a second route). Sentinel executes in strict order:

1. Re-authenticate the API key (active tenant, active app, unexpired key/grace window, `chat:complete` scope).
2. Validate request schema (`z.strictObject`), `Idempotency-Key`, and re-verify `metadata.purpose` against current `auth.allowedPurposes`.
3. Verify token signature (`kid` allowlist), Zod claim schema, `expiresAt > now`, exact `tenantId`/`applicationId`/`requestId`/`decisionId` match, and `payloadDigest` equality against both the resubmitted body and stored `processing_requests.request_hash`.
4. Verify current Warden `policyVersion === token.policyVersion` and matching `decisionVersion`. Fail closed if policy changed after approval.
5. Re-run **full PII inspection** (`inspectChatMessages`, including cross-message same-role and obfuscation checks).
6. Re-run **deterministic Warden** (`evaluateWithInspection`).
   - **Non-bypass invariant:** an approval token may resolve **only** the `REQUIRE_HUMAN_APPROVAL` hold matching `token.approvedRuleIds`. It **cannot** override `BLOCK`, **cannot** disable Vault redaction of `confirmed`/`probable` findings, and **cannot** relax any newly triggered rule.
   - If re-evaluation now yields `BLOCK`, reject `403 policy_blocked` without calling the provider.
   - If re-evaluation yields an unapproved `REQUIRE_HUMAN_APPROVAL` rule, reject `409 approval_insufficient`.
7. Atomically consume the nonce and persist the resumed request/decision (`status = 'processing'`) before egress.
8. Run **Vault redaction** if actionable findings exist (`ALLOW_REDACTED`).
9. Run the **mandatory independent egress re-scan gate** on the exact outbound payload (fail closed `503` on any residual actionable or obfuscated finding).
10. Invoke the external provider and run **Output DLP** on the response.

## Failure Modes

| Condition                                            | HTTP Status | Error Code                           | Provider Calls | Nonce Consumed?                                          |
| ---------------------------------------------------- | ----------- | ------------------------------------ | -------------- | -------------------------------------------------------- |
| Invalid signature / unknown `kid` / malformed token  | `401`       | `invalid_approval_token`             | `0`            | No                                                       |
| Expired token (`expiresAt <= now`)                   | `401`       | `approval_token_expired`             | `0`            | No                                                       |
| Cross-tenant or cross-application token reuse        | `403`       | `invalid_approval_token`             | `0`            | No                                                       |
| Revoked/expired API key or missing `chat:complete`   | `401`/`403` | `invalid_api_key`/`insufficient_...` | `0`            | No                                                       |
| Unregistered `metadata.purpose` after config change  | `403`       | `unregistered_purpose`               | `0`            | No                                                       |
| Payload modified (digest mismatch)                   | `409`       | `approval_payload_mismatch`          | `0`            | No                                                       |
| `policyVersion` or `decisionVersion` changed         | `409`       | `approval_policy_stale`              | `0`            | No                                                       |
| Replayed or concurrent duplicate token submission    | `409`       | `approval_token_replayed`            | `0`            | Already spent                                            |
| Fresh Warden returns `BLOCK` on resubmission         | `403`       | `policy_blocked`                     | `0`            | No (stays spent if post-consume, else revoked/unchanged) |
| Fresh unapproved `REQUIRE_HUMAN_APPROVAL` rule       | `409`       | `approval_insufficient`              | `0`            | No                                                       |
| Approver attempts to mint token for a `BLOCK` row    | `409`       | `decision_not_approvable`            | `0`            | N/A                                                      |
| Signing/verification key missing or DB failure       | `503`       | `approval_service_unavailable`       | `0`            | Fail closed                                              |
| Residual actionable/obfuscated PII on egress re-scan | `503`       | `egress_verification_failed`         | `0`            | Yes (spent)                                              |

Error responses and Pino logs must never echo raw tokens, raw `metadata.purpose`, or raw request content.

## Threat Mapping

Maps to [STRIDE.md](../threat-model/STRIDE.md):

- `T-001` (blocked request egress) & `T-003` (monotonically non-relaxable Warden): token cannot override `BLOCK`, cannot skip re-evaluation, and only releases matching `REQUIRE_HUMAN_APPROVAL` rule IDs.
- `T-002` (unredacted egress): Vault redaction + mandatory egress re-scan remain enforced on resumed requests.
- `T-004` (PII/secret leakage in logs/errors): approver preview excludes raw PII; raw approval tokens are never stored or logged (only `nonce_hash` and `approvalId`).
- `T-008` (cross-tenant isolation): `approval_grants` enforces `FORCE RLS`, composite FKs, and strict `tenantId`/`applicationId` claim binding.
- `T-009` (obfuscation/prompt injection): obfuscation triggers are re-inspected on resubmission; Cortex agents cannot mint approval tokens (`approverId` restricted to human RBAC).
- `T-010` (repudiation): immutable `audit_events` record `approvalId`, `approverId`, `originalRequestId`, `originalDecisionId`, and `nonce_hash` (hash-chained by Ledger in Phase 6).
- `T-012` (replay/enumeration): short TTL, atomic DB nonce consumption, and generic non-echoing errors prevent replay and cross-tenant probing.
- `T-014` (stale/unauthorized policy evidence): approver previews show only authorized, verified Lexicon citations.
- New threat to add in Phase 4 (`T-015`): approval-token forgery, key compromise, or TOCTOU double-spend — mitigated by dedicated Ed25519 signing keys with `kid` rotation, short TTL, canonical digest binding, and single-row atomic SQL consumption.

## Consequences & Trade-Offs

- **Positive:** Zero raw customer payload storage at rest in v1 (minimizes DPDP/DSAR retention and breach blast radius), strong cryptographic request binding, zero trust in cached pre-approval verdicts (full PII + Warden + egress re-run), and deterministic replay protection.
- **Trade-offs:** Callers must retain and resubmit the original payload after human approval (not suitable for fire-and-forget async webhooks without client cooperation). Policy updates during a pending review invalidate outstanding tokens and require re-approval.
- **Future Evolution:** If a later enterprise tier explicitly requires server-held asynchronous resume, introduce a separate ADR covering KMS envelope encryption, strict TTL auto-purge, access auditing, and DSAR erasure integration.

## Phase 4 Implementation Checklist

1. Replace `localeCompare` in `computeRequestFingerprint` with locale-independent canonical sorting (e.g., RFC 8785 JCS) and tag digest version `sha256-canon-v1`.
2. Add `approval_grants` migration with `ENABLE`/`FORCE RLS`, composite FKs, unique `(tenant_id, nonce_hash)`, and least-privilege grants (`app_runtime` cannot mint tokens directly; separate approval-issuer path/RBAC).
3. Add signing/verification service with dedicated Ed25519 keypair + `kid` rotation and strict fail-closed error handling.
4. Implement privacy-safe preview endpoint, approval-decision endpoint (human RBAC only, rejects `BLOCK`), and `X-VAJRA-Approval-Token` handling inside `POST /v1/chat/completions`.
5. Add unit, property, concurrency (two parallel submits → at most 1 provider call), and Testcontainers integration tests plus a dedicated ShieldBench Eval Card (`EC-0006`).
