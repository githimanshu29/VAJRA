import crypto from 'node:crypto';
import { and, desc, eq, lt, or } from 'drizzle-orm';
import type pg from 'pg';
import { z } from 'zod';
import {
  dataPrincipalRefSchema,
  type AuditEventRecord,
  type DecisionLevel,
  type DecisionRoute,
  type PaginatedAuditEventsResponse,
  type ProcessingRequestRecord,
  type ProcessingRequestStatus,
  type SecurityDecisionRecord,
} from '@vajra/shared-types';
import { auditEvents, processingRequests, securityDecisions } from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

const auditCursorPayloadSchema = z.strictObject({
  createdAt: z.iso.datetime(),
  id: z.uuid(),
});

export class InvalidAuditCursorError extends Error {
  constructor() {
    super('Invalid pagination cursor.');
    this.name = 'InvalidAuditCursorError';
  }
}

export interface BeginChatRequestInput {
  readonly tenantId: string;
  readonly applicationId: string;
  readonly apiKeyId: string;
  readonly correlationId: string;
  readonly idempotencyKey?: string | undefined;
  readonly requestHash?: string | undefined;
  readonly dataPrincipalRef?: string | undefined;
  readonly model: string;
  readonly purpose?: string | undefined;
}

export const MIN_PRINCIPAL_REF_SECRET_BYTES = 32;

/**
 * Derives a deterministic, tenant-scoped keyed pseudonym (`dp_v1_<64hex>`) for a
 * data-principal reference using HMAC-SHA256. Prevents dictionary reversal and
 * cross-tenant correlation while keeping DSAR/deletion lookups stable per tenant.
 */
export function deriveDataPrincipalRef(tenantId: string, rawRef: string, secret: Buffer): string {
  if (secret.length < MIN_PRINCIPAL_REF_SECRET_BYTES) {
    throw new Error('principalRefSecret must be at least 32 bytes.');
  }
  const digest = crypto
    .createHmac('sha256', secret)
    .update(`${tenantId}\0${rawRef}`, 'utf8')
    .digest('hex');
  return `dp_v1_${digest}`;
}

export type BeginChatRequestResult =
  | { readonly created: true; readonly requestId: string }
  | {
      readonly created: false;
      readonly matched: true;
      readonly existing: ProcessingRequestRecord;
    }
  | {
      readonly created: false;
      readonly matched: false;
      readonly existingRequestId: string | null;
    };

export const REQUEST_FINGERPRINT_VERSION = 'sha256-canon-v1' as const;

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (typeof value === 'object' && value !== null) {
    // Locale-independent UTF-16 code-unit sorting so ADR-0006 signed payload digests
    // stay identical across OS locales and Node versions.
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      compareCodeUnits(a, b),
    );
    const sorted: Record<string, unknown> = {};
    for (const [key, item] of entries) {
      if (item !== undefined) {
        sorted[key] = canonicalizeJson(item);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic, locale-independent SHA-256 fingerprint (`sha256-canon-v1`)
 * of a request payload without persisting raw prompts or personal information.
 */
export function computeRequestFingerprint(payload: unknown): string {
  const canonical = JSON.stringify(canonicalizeJson(payload));
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export interface PersistDecisionInput {
  readonly tenantId: string;
  readonly requestId: string;
  readonly correlationId: string;
  readonly apiKeyId: string;
  readonly decisionId: string;
  readonly baseDecision: DecisionLevel;
  readonly finalDecision: DecisionLevel;
  readonly route: DecisionRoute;
  readonly policyVersion: string;
  readonly reasonCode: string;
  readonly ruleIds: readonly string[];
  readonly status: ProcessingRequestStatus;
  readonly httpStatus?: number | undefined;
  readonly completed?: boolean | undefined;
}

export interface FinalizeRequestOutcomeInput {
  readonly tenantId: string;
  readonly requestId: string;
  readonly correlationId: string;
  readonly apiKeyId: string;
  readonly status: ProcessingRequestStatus;
  readonly httpStatus: number;
  readonly eventType: string;
  readonly outcome: string;
  readonly policyVersion?: string | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface ListAuditEventsInput {
  readonly tenantId: string;
  readonly limit: number;
  readonly cursor?: string | undefined;
}

export interface ReapStuckRequestsInput {
  readonly tenantId: string;
  readonly staleBefore: Date;
}

export interface ReapStuckRequestsResult {
  readonly reapedCount: number;
  readonly reapedRequestIds: readonly string[];
}

export interface SentinelRepository {
  beginChatRequest(input: BeginChatRequestInput): Promise<BeginChatRequestResult>;
  recordDecision(input: PersistDecisionInput): Promise<void>;
  finalizeRequestOutcome(input: FinalizeRequestOutcomeInput): Promise<void>;
  reapStuckRequests(input: ReapStuckRequestsInput): Promise<ReapStuckRequestsResult>;
  getRequestById(tenantId: string, requestId: string): Promise<ProcessingRequestRecord | null>;
  getDecisionById(tenantId: string, decisionId: string): Promise<SecurityDecisionRecord | null>;
  listAuditEvents(input: ListAuditEventsInput): Promise<PaginatedAuditEventsResponse>;
}

function getPgErrorCode(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null) {
    if ('code' in err && typeof err.code === 'string') {
      return err.code;
    }
    if ('cause' in err && typeof err.cause === 'object' && err.cause !== null) {
      if ('code' in err.cause && typeof err.cause.code === 'string') {
        return err.cause.code;
      }
    }
  }
  return undefined;
}

function encodeAuditCursor(createdAt: Date, id: string): string {
  return Buffer.from(JSON.stringify({ createdAt: createdAt.toISOString(), id }), 'utf8').toString(
    'base64url',
  );
}

function decodeAuditCursor(cursor: string): { readonly createdAt: Date; readonly id: string } {
  let rawJson: unknown;
  try {
    const decoded = Buffer.from(cursor, 'base64url').toString('utf8');
    rawJson = JSON.parse(decoded);
  } catch {
    throw new InvalidAuditCursorError();
  }
  const parsed = auditCursorPayloadSchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new InvalidAuditCursorError();
  }
  return {
    createdAt: new Date(parsed.data.createdAt),
    id: parsed.data.id,
  };
}

function mapProcessingRequest(
  row: typeof processingRequests.$inferSelect,
): ProcessingRequestRecord {
  return {
    id: row.id,
    correlationId: row.correlationId,
    idempotencyKey: row.idempotencyKey,
    dataPrincipalRef: row.dataPrincipalRef,
    status: row.status,
    route: row.route,
    model: row.model,
    purpose: row.purpose,
    httpStatus: row.httpStatus,
    createdAt: row.createdAt.toISOString(),
    completedAt: row.completedAt !== null ? row.completedAt.toISOString() : null,
  };
}

function mapSecurityDecision(row: typeof securityDecisions.$inferSelect): SecurityDecisionRecord {
  return {
    id: row.id,
    requestId: row.requestId,
    baseDecision: row.baseDecision,
    finalDecision: row.finalDecision,
    route: row.route,
    policyVersion: row.policyVersion,
    reasonCode: row.reasonCode,
    ruleIds: [...row.ruleIds],
    createdAt: row.createdAt.toISOString(),
  };
}

function mapAuditEvent(row: typeof auditEvents.$inferSelect): AuditEventRecord {
  return {
    id: row.id,
    requestId: row.requestId,
    correlationId: row.correlationId,
    eventType: row.eventType,
    outcome: row.outcome,
    actorType: row.actorType,
    actorId: row.actorId,
    policyVersion: row.policyVersion,
    metadata: row.metadata,
    createdAt: row.createdAt.toISOString(),
  };
}

/**
 * PostgreSQL/Drizzle implementation of Sentinel persistence.
 * Every operation executes strictly inside `withTenantTransaction` so PostgreSQL
 * FORCE RLS isolates every read and write under `app_runtime`.
 */
export function createPostgresSentinelRepository(pool: pg.Pool): SentinelRepository {
  return {
    async beginChatRequest(input: BeginChatRequestInput): Promise<BeginChatRequestResult> {
      if (input.dataPrincipalRef !== undefined) {
        dataPrincipalRefSchema.parse(input.dataPrincipalRef);
      }
      try {
        const inserted = await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
          const rows = await db
            .insert(processingRequests)
            .values({
              tenantId: input.tenantId,
              applicationId: input.applicationId,
              apiKeyId: input.apiKeyId,
              correlationId: input.correlationId,
              idempotencyKey: input.idempotencyKey ?? null,
              requestHash: input.requestHash ?? null,
              dataPrincipalRef: input.dataPrincipalRef ?? null,
              status: 'received',
              model: input.model,
              purpose: input.purpose ?? null,
            })
            .returning({ id: processingRequests.id });
          return rows[0];
        });

        if (inserted === undefined) {
          throw new Error('Failed to create processing_requests row.');
        }
        return { created: true, requestId: inserted.id };
      } catch (err) {
        if (input.idempotencyKey !== undefined && getPgErrorCode(err) === '23505') {
          const existing = await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
            const rows = await db
              .select()
              .from(processingRequests)
              .where(eq(processingRequests.idempotencyKey, input.idempotencyKey ?? ''))
              .limit(1);
            return rows[0];
          });
          if (
            existing !== undefined &&
            input.requestHash !== undefined &&
            existing.requestHash !== null &&
            existing.requestHash === input.requestHash
          ) {
            return {
              created: false,
              matched: true,
              existing: mapProcessingRequest(existing),
            };
          }
          return {
            created: false,
            matched: false,
            existingRequestId: existing?.id ?? null,
          };
        }
        throw err;
      }
    },

    async recordDecision(input: PersistDecisionInput): Promise<void> {
      await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        await db.insert(securityDecisions).values({
          id: input.decisionId,
          tenantId: input.tenantId,
          requestId: input.requestId,
          baseDecision: input.baseDecision,
          finalDecision: input.finalDecision,
          route: input.route,
          policyVersion: input.policyVersion,
          reasonCode: input.reasonCode,
          ruleIds: [...input.ruleIds],
        });

        await db
          .update(processingRequests)
          .set({
            status: input.status,
            route: input.route,
            ...(input.httpStatus !== undefined ? { httpStatus: input.httpStatus } : {}),
            ...(input.completed === true ? { completedAt: new Date() } : {}),
          })
          .where(eq(processingRequests.id, input.requestId));

        await db.insert(auditEvents).values({
          tenantId: input.tenantId,
          requestId: input.requestId,
          correlationId: input.correlationId,
          eventType: 'warden.decision_recorded',
          outcome: input.finalDecision,
          actorType: 'api_key',
          actorId: input.apiKeyId,
          policyVersion: input.policyVersion,
          metadata: {
            decisionId: input.decisionId,
            route: input.route,
            reasonCode: input.reasonCode,
            ruleIds: [...input.ruleIds],
            ...(input.httpStatus !== undefined ? { httpStatus: input.httpStatus } : {}),
          },
        });
      });
    },

    async finalizeRequestOutcome(input: FinalizeRequestOutcomeInput): Promise<void> {
      await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        await db
          .update(processingRequests)
          .set({
            status: input.status,
            httpStatus: input.httpStatus,
            completedAt: new Date(),
          })
          .where(eq(processingRequests.id, input.requestId));

        await db.insert(auditEvents).values({
          tenantId: input.tenantId,
          requestId: input.requestId,
          correlationId: input.correlationId,
          eventType: input.eventType,
          outcome: input.outcome,
          actorType: 'api_key',
          actorId: input.apiKeyId,
          policyVersion: input.policyVersion ?? null,
          metadata: {
            httpStatus: input.httpStatus,
            ...(input.metadata ?? {}),
          },
        });
      });
    },

    async reapStuckRequests(input: ReapStuckRequestsInput): Promise<ReapStuckRequestsResult> {
      return withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const reapedRows = await db
          .update(processingRequests)
          .set({
            status: 'failed',
            httpStatus: 504,
            completedAt: new Date(),
          })
          .where(
            and(
              eq(processingRequests.status, 'processing'),
              lt(processingRequests.createdAt, input.staleBefore),
            ),
          )
          .returning({
            id: processingRequests.id,
            correlationId: processingRequests.correlationId,
          });

        for (const row of reapedRows) {
          await db.insert(auditEvents).values({
            tenantId: input.tenantId,
            requestId: row.id,
            correlationId: row.correlationId,
            eventType: 'request.reaped_stuck',
            outcome: 'timeout',
            actorType: 'system',
            actorId: null,
            policyVersion: null,
            metadata: {
              httpStatus: 504,
              staleBefore: input.staleBefore.toISOString(),
            },
          });
        }

        return {
          reapedCount: reapedRows.length,
          reapedRequestIds: reapedRows.map((row) => row.id),
        };
      });
    },

    async getRequestById(
      tenantId: string,
      requestId: string,
    ): Promise<ProcessingRequestRecord | null> {
      const row = await withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(processingRequests)
          .where(eq(processingRequests.id, requestId))
          .limit(1);
        return rows[0];
      });
      return row !== undefined ? mapProcessingRequest(row) : null;
    },

    async getDecisionById(
      tenantId: string,
      decisionId: string,
    ): Promise<SecurityDecisionRecord | null> {
      const row = await withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(securityDecisions)
          .where(eq(securityDecisions.id, decisionId))
          .limit(1);
        return rows[0];
      });
      return row !== undefined ? mapSecurityDecision(row) : null;
    },

    async listAuditEvents(input: ListAuditEventsInput): Promise<PaginatedAuditEventsResponse> {
      const decodedCursor = input.cursor !== undefined ? decodeAuditCursor(input.cursor) : null;

      const rows = await withTenantTransaction(pool, input.tenantId, ({ db }) => {
        const query = db
          .select()
          .from(auditEvents)
          .orderBy(desc(auditEvents.createdAt), desc(auditEvents.id))
          .limit(input.limit + 1);

        if (decodedCursor !== null) {
          return query.where(
            or(
              lt(auditEvents.createdAt, decodedCursor.createdAt),
              and(
                eq(auditEvents.createdAt, decodedCursor.createdAt),
                lt(auditEvents.id, decodedCursor.id),
              ),
            ),
          );
        }
        return query;
      });

      const hasMore = rows.length > input.limit;
      const pageRows = hasMore ? rows.slice(0, input.limit) : rows;
      const lastRow = pageRows[pageRows.length - 1];

      return {
        items: pageRows.map(mapAuditEvent),
        nextCursor:
          hasMore && lastRow !== undefined
            ? encodeAuditCursor(lastRow.createdAt, lastRow.id)
            : null,
        limit: input.limit,
      };
    },
  };
}
