import { and, desc, eq } from 'drizzle-orm';
import type pg from 'pg';
import type {
  ApprovalGrantState,
  DecisionLevel,
  ProcessingRequestStatus,
} from '@vajra/shared-types';
import {
  approvalGrants,
  auditEvents,
  processingRequests,
  securityDecisions,
} from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

export interface PendingApprovalPreviewData {
  readonly requestId: string;
  readonly applicationId: string;
  readonly decisionId: string;
  readonly status: ProcessingRequestStatus;
  readonly model: string;
  readonly purpose: string | null;
  readonly dataPrincipalRef: string | null;
  readonly requestHash: string | null;
  readonly baseDecision: DecisionLevel;
  readonly finalDecision: DecisionLevel;
  readonly policyVersion: string;
  readonly reasonCode: string;
  readonly ruleIds: readonly string[];
  readonly createdAt: Date;
}

export interface ApprovalGrantRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly applicationId: string;
  readonly requestId: string;
  readonly decisionId: string;
  readonly payloadDigest: string;
  readonly digestVersion: string;
  readonly policyVersion: string;
  readonly decisionVersion: number;
  readonly approvedRuleIds: readonly string[];
  readonly approverId: string;
  readonly approverActorType: 'api_key' | 'member';
  readonly nonceHash: string;
  readonly state: ApprovalGrantState;
  readonly expiresAt: Date;
  readonly consumedAt: Date | null;
  readonly consumedByRequestId: string | null;
  readonly createdAt: Date;
}

export interface CreateApprovalGrantInput {
  readonly id: string;
  readonly tenantId: string;
  readonly applicationId: string;
  readonly requestId: string;
  readonly decisionId: string;
  readonly correlationId: string;
  readonly payloadDigest: string;
  readonly digestVersion: string;
  readonly policyVersion: string;
  readonly decisionVersion: number;
  readonly approvedRuleIds: readonly string[];
  readonly approverId: string;
  readonly approverActorType: 'api_key' | 'member';
  readonly nonceHash: string;
  readonly expiresAt: Date;
}

export interface ConsumeApprovalGrantInput {
  readonly tenantId: string;
  readonly approvalId: string;
  readonly nonceHash: string;
  readonly consumedByRequestId: string;
  readonly now?: Date | undefined;
}

export interface RecordApprovalRejectionInput {
  readonly tenantId: string;
  readonly requestId: string;
  readonly decisionId: string;
  readonly correlationId: string;
  readonly approverId: string;
  readonly approverActorType: 'api_key' | 'member';
  readonly policyVersion: string;
}

export interface ApprovalRepository {
  getPendingApprovalPreview(
    tenantId: string,
    requestId: string,
  ): Promise<PendingApprovalPreviewData | null>;
  createApprovalGrant(input: CreateApprovalGrantInput): Promise<ApprovalGrantRecord>;
  isApprovalGrantConsumable?(input: {
    readonly tenantId: string;
    readonly approvalId: string;
    readonly nonceHash: string;
    readonly now?: Date | undefined;
  }): Promise<boolean>;
  consumeApprovalGrantAtomic(input: ConsumeApprovalGrantInput): Promise<boolean>;
  recordApprovalRejection(input: RecordApprovalRejectionInput): Promise<boolean>;
}

function toGrantRecord(row: typeof approvalGrants.$inferSelect): ApprovalGrantRecord {
  return {
    id: row.id,
    tenantId: row.tenantId,
    applicationId: row.applicationId,
    requestId: row.requestId,
    decisionId: row.decisionId,
    payloadDigest: row.payloadDigest,
    digestVersion: row.digestVersion,
    policyVersion: row.policyVersion,
    decisionVersion: row.decisionVersion,
    approvedRuleIds: [...row.approvedRuleIds],
    approverId: row.approverId,
    approverActorType: row.approverActorType === 'member' ? 'member' : 'api_key',
    nonceHash: row.nonceHash,
    state: row.state as ApprovalGrantState,
    expiresAt: row.expiresAt,
    consumedAt: row.consumedAt,
    consumedByRequestId: row.consumedByRequestId,
    createdAt: row.createdAt,
  };
}

/**
 * Tenant-isolated repository implementing ADR-0006 single-use approval grants
 * (no encrypted payload escrow; atomic SQL nonce consumption).
 */
export function createPostgresApprovalRepository(pool: pg.Pool): ApprovalRepository {
  return {
    async getPendingApprovalPreview(
      tenantId: string,
      requestId: string,
    ): Promise<PendingApprovalPreviewData | null> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const [reqRow] = await db
          .select()
          .from(processingRequests)
          .where(
            and(eq(processingRequests.tenantId, tenantId), eq(processingRequests.id, requestId)),
          )
          .limit(1);
        if (reqRow === undefined) {
          return null;
        }
        const [decRow] = await db
          .select()
          .from(securityDecisions)
          .where(
            and(
              eq(securityDecisions.tenantId, tenantId),
              eq(securityDecisions.requestId, requestId),
            ),
          )
          .orderBy(desc(securityDecisions.createdAt))
          .limit(1);
        if (decRow === undefined) {
          return null;
        }
        return {
          requestId: reqRow.id,
          applicationId: reqRow.applicationId,
          decisionId: decRow.id,
          status: reqRow.status,
          model: reqRow.model,
          purpose: reqRow.purpose,
          dataPrincipalRef: reqRow.dataPrincipalRef,
          requestHash: reqRow.requestHash,
          baseDecision: decRow.baseDecision,
          finalDecision: decRow.finalDecision,
          policyVersion: decRow.policyVersion,
          reasonCode: decRow.reasonCode,
          ruleIds: [...decRow.ruleIds],
          createdAt: reqRow.createdAt,
        };
      });
    },

    async createApprovalGrant(input: CreateApprovalGrantInput): Promise<ApprovalGrantRecord> {
      return withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const [inserted] = await db
          .insert(approvalGrants)
          .values({
            id: input.id,
            tenantId: input.tenantId,
            applicationId: input.applicationId,
            requestId: input.requestId,
            decisionId: input.decisionId,
            payloadDigest: input.payloadDigest,
            digestVersion: input.digestVersion,
            policyVersion: input.policyVersion,
            decisionVersion: input.decisionVersion,
            approvedRuleIds: [...input.approvedRuleIds],
            approverId: input.approverId,
            approverActorType: input.approverActorType,
            nonceHash: input.nonceHash,
            state: 'issued',
            expiresAt: input.expiresAt,
          })
          .returning();
        if (inserted === undefined) {
          throw new Error('Failed to create approval grant.');
        }

        // Record metadata only — never log or persist raw approval token material.
        await db.insert(auditEvents).values({
          tenantId: input.tenantId,
          requestId: input.requestId,
          correlationId: input.correlationId,
          eventType: 'approval.granted',
          outcome: 'issued',
          actorType: input.approverActorType,
          actorId: input.approverId,
          policyVersion: input.policyVersion,
          metadata: {
            approvalId: inserted.id,
            decisionId: input.decisionId,
            nonceHash: input.nonceHash,
            expiresAt: input.expiresAt.toISOString(),
            approvedRuleIds: [...input.approvedRuleIds],
          },
        });

        return toGrantRecord(inserted);
      });
    },

    async isApprovalGrantConsumable(input): Promise<boolean> {
      const now = input.now ?? new Date();
      return withTenantTransaction(pool, input.tenantId, async ({ client }) => {
        const result = await client.query<{ id: string }>(
          `SELECT id
           FROM public.approval_grants
           WHERE tenant_id = $1
             AND id = $2
             AND nonce_hash = $3
             AND state = 'issued'
             AND expires_at > $4
           LIMIT 1;`,
          [input.tenantId, input.approvalId, input.nonceHash, now],
        );
        return result.rowCount === 1;
      });
    },

    async consumeApprovalGrantAtomic(input: ConsumeApprovalGrantInput): Promise<boolean> {
      const now = input.now ?? new Date();
      return withTenantTransaction(pool, input.tenantId, async ({ client }) => {
        const result = await client.query<{ id: string }>(
          `UPDATE public.approval_grants
           SET state = 'consumed', consumed_at = $5, consumed_by_request_id = $4
           WHERE tenant_id = $1
             AND id = $2
             AND nonce_hash = $3
             AND state = 'issued'
             AND expires_at > $5
           RETURNING id;`,
          [input.tenantId, input.approvalId, input.nonceHash, input.consumedByRequestId, now],
        );
        return result.rowCount === 1;
      });
    },

    async recordApprovalRejection(input: RecordApprovalRejectionInput): Promise<boolean> {
      return withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const updated = await db
          .update(processingRequests)
          .set({ status: 'blocked', httpStatus: 403, completedAt: new Date() })
          .where(
            and(
              eq(processingRequests.tenantId, input.tenantId),
              eq(processingRequests.id, input.requestId),
              eq(processingRequests.status, 'pending_approval'),
            ),
          )
          .returning({ id: processingRequests.id });
        if (updated.length !== 1) {
          return false;
        }
        await db.insert(auditEvents).values({
          tenantId: input.tenantId,
          requestId: input.requestId,
          correlationId: input.correlationId,
          eventType: 'approval.rejected',
          outcome: 'blocked',
          actorType: input.approverActorType,
          actorId: input.approverId,
          policyVersion: input.policyVersion,
          metadata: { decisionId: input.decisionId },
        });
        return true;
      });
    },
  };
}
