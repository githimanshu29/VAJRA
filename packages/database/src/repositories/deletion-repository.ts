import crypto from 'node:crypto';
import { and, asc, eq, lte } from 'drizzle-orm';
import type pg from 'pg';
import {
  deletionJobRecordSchema,
  outboxEventRecordSchema,
  type DeletionJobRecord,
  type DeletionJobStatus,
  type DeletionStepResult,
  type OutboxEventRecord,
} from '@vajra/shared-types';
import { consentRecords, deletionJobs, outboxEvents, processingRequests } from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

export const DELETION_OUTBOX_JOB_TYPE = 'data_principal_deletion' as const;

export interface CreateDeletionJobInput {
  readonly tenantId: string;
  readonly applicationId: string;
  readonly requestedByApiKeyId: string;
  readonly correlationId: string;
  readonly traceId?: string | null | undefined;
  readonly idempotencyKey: string;
  readonly dataPrincipalRef: string;
  readonly reasonCode: string;
  readonly maxAttempts?: number | undefined;
}

export type CreateDeletionJobResult =
  | { readonly created: true; readonly job: DeletionJobRecord }
  | { readonly created: false; readonly matched: true; readonly job: DeletionJobRecord }
  | { readonly created: false; readonly matched: false };

export interface DeletionRepository {
  createDeletionJobWithOutbox(input: CreateDeletionJobInput): Promise<CreateDeletionJobResult>;
  getDeletionJobById(tenantId: string, jobId: string): Promise<DeletionJobRecord | null>;
  requestRetry(tenantId: string, jobId: string): Promise<DeletionJobRecord | null>;
  updateJobProgress(input: {
    readonly tenantId: string;
    readonly jobId: string;
    readonly status: DeletionJobStatus;
    readonly attempts: number;
    readonly stepResults: Readonly<Record<string, DeletionStepResult>>;
    readonly lastErrorCode: string | null;
    readonly completedAt: Date | null;
  }): Promise<DeletionJobRecord | null>;
  anonymizePrincipalRequests(tenantId: string, dataPrincipalRef: string): Promise<number>;
  deletePrincipalConsentRecords(tenantId: string, dataPrincipalRef: string): Promise<number>;
  recordConsentEvidence?(input: {
    readonly tenantId: string;
    readonly dataPrincipalRef: string;
    readonly purpose: string;
    readonly eventType: 'withdrawn' | 'erased';
    readonly sourceRef: string;
  }): Promise<void>;
  purgeExpiredDeletionJobs?(tenantId: string, now?: Date): Promise<number>;
  listPendingOutboxEvents(
    tenantId: string,
    limit: number,
    now?: Date,
  ): Promise<OutboxEventRecord[]>;
  markOutboxDispatched(tenantId: string, eventId: string): Promise<void>;
  markOutboxFailed(input: {
    readonly tenantId: string;
    readonly eventId: string;
    readonly attempts: number;
    readonly maxAttempts: number;
    readonly errorCode: string;
    readonly nextAttemptAt: Date;
  }): Promise<void>;
}

function getPgErrorCode(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null) {
    if ('code' in err && typeof err.code === 'string') return err.code;
    if ('cause' in err && typeof err.cause === 'object' && err.cause !== null) {
      if ('code' in err.cause && typeof err.cause.code === 'string') return err.cause.code;
    }
  }
  return undefined;
}

function mapJob(row: typeof deletionJobs.$inferSelect): DeletionJobRecord {
  return deletionJobRecordSchema.parse({
    id: row.id,
    tenantId: row.tenantId,
    applicationId: row.applicationId,
    correlationId: row.correlationId,
    traceId: row.traceId,
    idempotencyKey: row.idempotencyKey,
    dataPrincipalRef: row.dataPrincipalRef,
    reasonCode: row.reasonCode,
    status: row.status,
    attempts: row.attempts,
    maxAttempts: row.maxAttempts,
    stepResults: row.stepResults,
    providerDeletionClaimed: false,
    lastErrorCode: row.lastErrorCode,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
    completedAt: row.completedAt !== null ? row.completedAt.toISOString() : null,
  });
}

function mapOutbox(row: typeof outboxEvents.$inferSelect): OutboxEventRecord {
  return outboxEventRecordSchema.parse({
    id: row.id,
    tenantId: row.tenantId,
    jobType: row.jobType,
    aggregateId: row.aggregateId,
    idempotencyKey: row.idempotencyKey,
    traceId: row.traceId,
    payload: row.payload,
    status: row.status,
    attempts: row.attempts,
    maxAttempts: row.maxAttempts,
    lastErrorCode: row.lastErrorCode,
    nextAttemptAt: row.nextAttemptAt.toISOString(),
    createdAt: row.createdAt.toISOString(),
    dispatchedAt: row.dispatchedAt !== null ? row.dispatchedAt.toISOString() : null,
  });
}

/**
 * PostgreSQL/Drizzle repository for deletion jobs and transactional outbox.
 * Every operation runs strictly inside `withTenantTransaction` under `FORCE RLS`.
 */
export function createPostgresDeletionRepository(pool: pg.Pool): DeletionRepository {
  return {
    async createDeletionJobWithOutbox(
      input: CreateDeletionJobInput,
    ): Promise<CreateDeletionJobResult> {
      try {
        const job = await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
          const inserted = await db
            .insert(deletionJobs)
            .values({
              tenantId: input.tenantId,
              applicationId: input.applicationId,
              requestedByApiKeyId: input.requestedByApiKeyId,
              correlationId: input.correlationId,
              traceId: input.traceId ?? null,
              idempotencyKey: input.idempotencyKey,
              dataPrincipalRef: input.dataPrincipalRef,
              reasonCode: input.reasonCode,
              status: 'queued',
              attempts: 0,
              maxAttempts: input.maxAttempts ?? 3,
              providerDeletionClaimed: false,
            })
            .returning();
          const row = inserted[0];
          if (row === undefined) {
            throw new Error('Failed to create deletion_jobs row.');
          }
          await db.insert(outboxEvents).values({
            tenantId: input.tenantId,
            jobType: DELETION_OUTBOX_JOB_TYPE,
            aggregateId: row.id,
            idempotencyKey: input.idempotencyKey,
            traceId: input.traceId ?? null,
            payload: {
              deletionJobId: row.id,
              dataPrincipalRef: input.dataPrincipalRef,
              correlationId: input.correlationId,
            },
            status: 'pending',
          });
          return mapJob(row);
        });
        return { created: true, job };
      } catch (err) {
        if (getPgErrorCode(err) === '23505') {
          const existing = await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
            const rows = await db
              .select()
              .from(deletionJobs)
              .where(
                and(
                  eq(deletionJobs.tenantId, input.tenantId),
                  eq(deletionJobs.idempotencyKey, input.idempotencyKey),
                ),
              )
              .limit(1);
            return rows[0];
          });
          if (existing !== undefined && existing.dataPrincipalRef === input.dataPrincipalRef) {
            return { created: false, matched: true, job: mapJob(existing) };
          }
          return { created: false, matched: false };
        }
        throw err;
      }
    },

    async getDeletionJobById(tenantId: string, jobId: string): Promise<DeletionJobRecord | null> {
      const row = await withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(deletionJobs)
          .where(and(eq(deletionJobs.tenantId, tenantId), eq(deletionJobs.id, jobId)))
          .limit(1);
        return rows[0];
      });
      return row !== undefined ? mapJob(row) : null;
    },

    async requestRetry(tenantId: string, jobId: string): Promise<DeletionJobRecord | null> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const existingRows = await db
          .select()
          .from(deletionJobs)
          .where(and(eq(deletionJobs.tenantId, tenantId), eq(deletionJobs.id, jobId)))
          .limit(1);
        const existing = existingRows[0];
        if (existing === undefined) return null;
        if (
          existing.status !== 'partial' &&
          existing.status !== 'failed' &&
          existing.status !== 'dead_letter'
        ) {
          return mapJob(existing);
        }
        const now = new Date();
        const updatedRows = await db
          .update(deletionJobs)
          .set({
            status: 'queued',
            attempts: 0,
            lastErrorCode: null,
            updatedAt: now,
            completedAt: null,
          })
          .where(and(eq(deletionJobs.tenantId, tenantId), eq(deletionJobs.id, jobId)))
          .returning();
        const updated = updatedRows[0];
        if (updated === undefined) return null;
        await db.insert(outboxEvents).values({
          tenantId,
          jobType: DELETION_OUTBOX_JOB_TYPE,
          aggregateId: updated.id,
          idempotencyKey: `${updated.idempotencyKey}:retry:${crypto.randomUUID().slice(0, 8)}`,
          traceId: updated.traceId,
          payload: {
            deletionJobId: updated.id,
            dataPrincipalRef: updated.dataPrincipalRef,
            correlationId: updated.correlationId,
          },
          status: 'pending',
        });
        return mapJob(updated);
      });
    },

    async updateJobProgress(input): Promise<DeletionJobRecord | null> {
      return withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const rows = await db
          .update(deletionJobs)
          .set({
            status: input.status,
            attempts: input.attempts,
            stepResults: { ...input.stepResults },
            lastErrorCode: input.lastErrorCode,
            updatedAt: new Date(),
            completedAt: input.completedAt,
          })
          .where(and(eq(deletionJobs.tenantId, input.tenantId), eq(deletionJobs.id, input.jobId)))
          .returning();
        return rows[0] !== undefined ? mapJob(rows[0]) : null;
      });
    },

    async anonymizePrincipalRequests(tenantId: string, dataPrincipalRef: string): Promise<number> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .update(processingRequests)
          .set({ dataPrincipalRef: null })
          .where(
            and(
              eq(processingRequests.tenantId, tenantId),
              eq(processingRequests.dataPrincipalRef, dataPrincipalRef),
            ),
          )
          .returning({ id: processingRequests.id });
        return rows.length;
      });
    },

    async deletePrincipalConsentRecords(
      tenantId: string,
      dataPrincipalRef: string,
    ): Promise<number> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .delete(consentRecords)
          .where(
            and(
              eq(consentRecords.tenantId, tenantId),
              eq(consentRecords.subjectRef, dataPrincipalRef),
            ),
          )
          .returning({ id: consentRecords.id });
        return rows.length;
      });
    },

    async recordConsentEvidence(input): Promise<void> {
      await withTenantTransaction(pool, input.tenantId, async ({ client }) => {
        await client.query(
          `INSERT INTO public.consent_evidence_events
             (tenant_id, data_principal_ref, purpose, event_type, source_ref)
           VALUES ($1, $2, $3, $4, $5);`,
          [input.tenantId, input.dataPrincipalRef, input.purpose, input.eventType, input.sourceRef],
        );
      });
    },

    async purgeExpiredDeletionJobs(tenantId: string, now: Date = new Date()): Promise<number> {
      return withTenantTransaction(pool, tenantId, async ({ client }) => {
        const res = await client.query<{ id: string }>(
          `DELETE FROM public.deletion_jobs
           WHERE tenant_id = $1
             AND status = 'completed'
             AND retention_expires_at <= $2
           RETURNING id;`,
          [tenantId, now],
        );
        return res.rowCount ?? 0;
      });
    },

    async listPendingOutboxEvents(
      tenantId: string,
      limit: number,
      now: Date = new Date(),
    ): Promise<OutboxEventRecord[]> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(outboxEvents)
          .where(
            and(
              eq(outboxEvents.tenantId, tenantId),
              eq(outboxEvents.status, 'pending'),
              lte(outboxEvents.nextAttemptAt, now),
            ),
          )
          .orderBy(asc(outboxEvents.createdAt))
          .limit(limit);
        return rows.map(mapOutbox);
      });
    },

    async markOutboxDispatched(tenantId: string, eventId: string): Promise<void> {
      await withTenantTransaction(pool, tenantId, async ({ db }) => {
        await db
          .update(outboxEvents)
          .set({ status: 'dispatched', dispatchedAt: new Date() })
          .where(and(eq(outboxEvents.tenantId, tenantId), eq(outboxEvents.id, eventId)));
      });
    },

    async markOutboxFailed(input): Promise<void> {
      const deadLetter = input.attempts >= input.maxAttempts;
      await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        await db
          .update(outboxEvents)
          .set({
            status: deadLetter ? 'dead_letter' : 'pending',
            attempts: input.attempts,
            lastErrorCode: input.errorCode,
            nextAttemptAt: input.nextAttemptAt,
          })
          .where(
            and(eq(outboxEvents.tenantId, input.tenantId), eq(outboxEvents.id, input.eventId)),
          );
      });
    },
  };
}

export function createInMemoryDeletionRepository(): DeletionRepository {
  const jobs = new Map<string, DeletionJobRecord>();
  const idem = new Map<string, string>();
  const outbox = new Map<string, OutboxEventRecord>();
  const principalRequests = new Map<string, number>();
  const principalConsents = new Map<string, number>();
  const consentEvidence: Array<{
    tenantId: string;
    dataPrincipalRef: string;
    purpose: string;
    eventType: 'withdrawn' | 'erased';
    sourceRef: string;
  }> = [];

  return {
    createDeletionJobWithOutbox(input): Promise<CreateDeletionJobResult> {
      const key = `${input.tenantId}:${input.idempotencyKey}`;
      const existingId = idem.get(key);
      if (existingId !== undefined) {
        const existing = jobs.get(existingId);
        if (existing !== undefined && existing.dataPrincipalRef === input.dataPrincipalRef) {
          return Promise.resolve({ created: false, matched: true, job: structuredClone(existing) });
        }
        return Promise.resolve({ created: false, matched: false });
      }
      const now = new Date().toISOString();
      const job: DeletionJobRecord = {
        id: crypto.randomUUID(),
        tenantId: input.tenantId,
        applicationId: input.applicationId,
        correlationId: input.correlationId,
        traceId: input.traceId ?? null,
        idempotencyKey: input.idempotencyKey,
        dataPrincipalRef: input.dataPrincipalRef,
        reasonCode: input.reasonCode,
        status: 'queued',
        attempts: 0,
        maxAttempts: input.maxAttempts ?? 3,
        stepResults: {},
        providerDeletionClaimed: false,
        lastErrorCode: null,
        createdAt: now,
        updatedAt: now,
        completedAt: null,
      };
      jobs.set(job.id, job);
      idem.set(key, job.id);
      const ev: OutboxEventRecord = {
        id: crypto.randomUUID(),
        tenantId: input.tenantId,
        jobType: DELETION_OUTBOX_JOB_TYPE,
        aggregateId: job.id,
        idempotencyKey: input.idempotencyKey,
        traceId: input.traceId ?? null,
        payload: {
          deletionJobId: job.id,
          dataPrincipalRef: input.dataPrincipalRef,
          correlationId: input.correlationId,
        },
        status: 'pending',
        attempts: 0,
        maxAttempts: 5,
        lastErrorCode: null,
        nextAttemptAt: now,
        createdAt: now,
        dispatchedAt: null,
      };
      outbox.set(ev.id, ev);
      return Promise.resolve({ created: true, job: structuredClone(job) });
    },

    getDeletionJobById(tenantId, jobId): Promise<DeletionJobRecord | null> {
      const job = jobs.get(jobId);
      return Promise.resolve(
        job !== undefined && job.tenantId === tenantId ? structuredClone(job) : null,
      );
    },

    requestRetry(tenantId, jobId): Promise<DeletionJobRecord | null> {
      const job = jobs.get(jobId);
      if (job === undefined || job.tenantId !== tenantId) return Promise.resolve(null);
      if (job.status !== 'partial' && job.status !== 'failed' && job.status !== 'dead_letter') {
        return Promise.resolve(structuredClone(job));
      }
      const now = new Date().toISOString();
      const updated: DeletionJobRecord = {
        ...job,
        status: 'queued',
        attempts: 0,
        lastErrorCode: null,
        updatedAt: now,
        completedAt: null,
      };
      jobs.set(job.id, updated);
      const ev: OutboxEventRecord = {
        id: crypto.randomUUID(),
        tenantId,
        jobType: DELETION_OUTBOX_JOB_TYPE,
        aggregateId: updated.id,
        idempotencyKey: `${updated.idempotencyKey}:retry:${crypto.randomUUID().slice(0, 8)}`,
        traceId: updated.traceId,
        payload: {
          deletionJobId: updated.id,
          dataPrincipalRef: updated.dataPrincipalRef,
          correlationId: updated.correlationId,
        },
        status: 'pending',
        attempts: 0,
        maxAttempts: 5,
        lastErrorCode: null,
        nextAttemptAt: now,
        createdAt: now,
        dispatchedAt: null,
      };
      outbox.set(ev.id, ev);
      return Promise.resolve(structuredClone(updated));
    },

    updateJobProgress(input): Promise<DeletionJobRecord | null> {
      const job = jobs.get(input.jobId);
      if (job === undefined || job.tenantId !== input.tenantId) return Promise.resolve(null);
      const updated: DeletionJobRecord = {
        ...job,
        status: input.status,
        attempts: input.attempts,
        stepResults: structuredClone(input.stepResults),
        lastErrorCode: input.lastErrorCode,
        updatedAt: new Date().toISOString(),
        completedAt: input.completedAt !== null ? input.completedAt.toISOString() : null,
      };
      jobs.set(updated.id, updated);
      return Promise.resolve(structuredClone(updated));
    },

    anonymizePrincipalRequests(tenantId, dataPrincipalRef): Promise<number> {
      const k = `${tenantId}:${dataPrincipalRef}`;
      const count = principalRequests.get(k) ?? 0;
      principalRequests.set(k, 0);
      return Promise.resolve(count);
    },

    deletePrincipalConsentRecords(tenantId, dataPrincipalRef): Promise<number> {
      const k = `${tenantId}:${dataPrincipalRef}`;
      const count = principalConsents.get(k) ?? 0;
      principalConsents.set(k, 0);
      return Promise.resolve(count);
    },

    recordConsentEvidence(input): Promise<void> {
      consentEvidence.push({ ...input });
      return Promise.resolve();
    },

    purgeExpiredDeletionJobs(tenantId, now = new Date()): Promise<number> {
      const cutoff = now.getTime() - 90 * 24 * 60 * 60 * 1000;
      let removed = 0;
      for (const [id, job] of jobs.entries()) {
        if (
          job.tenantId === tenantId &&
          job.status === 'completed' &&
          job.completedAt !== null &&
          new Date(job.completedAt).getTime() <= cutoff
        ) {
          jobs.delete(id);
          removed += 1;
        }
      }
      return Promise.resolve(removed);
    },

    listPendingOutboxEvents(tenantId, limit, now = new Date()): Promise<OutboxEventRecord[]> {
      const items = [...outbox.values()]
        .filter(
          (e) =>
            e.tenantId === tenantId &&
            e.status === 'pending' &&
            new Date(e.nextAttemptAt).getTime() <= now.getTime(),
        )
        .slice(0, limit);
      return Promise.resolve(structuredClone(items));
    },

    markOutboxDispatched(tenantId, eventId): Promise<void> {
      const e = outbox.get(eventId);
      if (e !== undefined && e.tenantId === tenantId) {
        outbox.set(eventId, { ...e, status: 'dispatched', dispatchedAt: new Date().toISOString() });
      }
      return Promise.resolve();
    },

    markOutboxFailed(input): Promise<void> {
      const e = outbox.get(input.eventId);
      if (e !== undefined && e.tenantId === input.tenantId) {
        outbox.set(input.eventId, {
          ...e,
          status: input.attempts >= input.maxAttempts ? 'dead_letter' : 'pending',
          attempts: input.attempts,
          lastErrorCode: input.errorCode,
          nextAttemptAt: input.nextAttemptAt.toISOString(),
        });
      }
      return Promise.resolve();
    },
  };
}
