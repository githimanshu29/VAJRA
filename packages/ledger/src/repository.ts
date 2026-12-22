import crypto from 'node:crypto';
import { and, asc, desc, eq, gt, gte, lte, sql } from 'drizzle-orm';
import type pg from 'pg';
import { ledgerAnchors, ledgerEvents, withTenantTransaction } from '@vajra/database';
import {
  ledgerAnchorRecordSchema,
  ledgerEventRecordSchema,
  type LedgerAnchorRecord,
  type LedgerEventRecord,
  type PaginatedLedgerEventsResponse,
} from '@vajra/shared-types';
import type { ExternalAnchorSink } from './anchor-sink.js';
import { computeLedgerEventHash, GENESIS_PREV_HASH } from './hash-chain.js';
import { computeMerkleRoot } from './merkle.js';
import type { LedgerRootSigner } from './signing.js';

export interface AppendLedgerEventInput {
  readonly tenantId: string;
  readonly requestId?: string | null | undefined;
  readonly correlationId: string;
  readonly traceId?: string | null | undefined;
  readonly eventType: string;
  readonly outcome: string;
  readonly actorType: 'api_key' | 'member' | 'system' | 'worker';
  readonly actorId?: string | null | undefined;
  readonly policyVersion?: string | null | undefined;
  readonly detectorVersion?: string | null | undefined;
  readonly routerVersion?: string | null | undefined;
  readonly agentVersion?: string | null | undefined;
  readonly signingKeyId?: string | null | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly occurredAt?: Date | undefined;
}

export interface LedgerRepository {
  appendEvent(input: AppendLedgerEventInput): Promise<LedgerEventRecord>;
  listEvents(input: {
    readonly tenantId: string;
    readonly limit: number;
    readonly afterSeq?: number | undefined;
  }): Promise<PaginatedLedgerEventsResponse>;
  listAllEvents(tenantId: string): Promise<LedgerEventRecord[]>;
  listEventsInRange(tenantId: string, fromSeq: number, toSeq: number): Promise<LedgerEventRecord[]>;
  recordAnchor(anchor: LedgerAnchorRecord): Promise<LedgerAnchorRecord>;
  listAnchors(tenantId: string): Promise<LedgerAnchorRecord[]>;
}

const FORBIDDEN_LEDGER_KEYS = new Set([
  'messages',
  'prompt',
  'content',
  'rawPii',
  'rawPrompt',
  'apiKey',
  'authorization',
  'approvalToken',
  'privateKey',
  'privateKeyPem',
  'password',
  'secret',
  'nonce',
]);

function scrubLedgerMetadata(
  input: Readonly<Record<string, unknown>> | undefined,
): Record<string, unknown> {
  if (input === undefined) return {};
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (FORBIDDEN_LEDGER_KEYS.has(key)) {
      out[key] = '[REDACTED]';
      continue;
    }
    if (Array.isArray(value)) {
      out[key] = value.map((item: unknown) =>
        typeof item === 'object' && item !== null
          ? scrubLedgerMetadata(item as Record<string, unknown>)
          : item,
      );
      continue;
    }
    if (typeof value === 'object' && value !== null) {
      out[key] = scrubLedgerMetadata(value as Record<string, unknown>);
      continue;
    }
    out[key] = value;
  }
  return out;
}

function mapEvent(row: typeof ledgerEvents.$inferSelect): LedgerEventRecord {
  return ledgerEventRecordSchema.parse({
    id: row.id,
    tenantId: row.tenantId,
    seqNum: row.seqNum,
    occurredAt: row.occurredAt.toISOString(),
    requestId: row.requestId,
    correlationId: row.correlationId,
    traceId: row.traceId,
    eventType: row.eventType,
    outcome: row.outcome,
    actorType: row.actorType,
    actorId: row.actorId,
    policyVersion: row.policyVersion,
    detectorVersion: row.detectorVersion,
    routerVersion: row.routerVersion,
    agentVersion: row.agentVersion,
    prevHash: row.prevHash,
    eventHash: row.eventHash,
    signingKeyId: row.signingKeyId,
    metadata: row.metadata,
  });
}

function mapAnchor(row: typeof ledgerAnchors.$inferSelect): LedgerAnchorRecord {
  return ledgerAnchorRecordSchema.parse({
    id: row.id,
    tenantId: row.tenantId,
    fromSeq: row.fromSeq,
    toSeq: row.toSeq,
    eventCount: row.eventCount,
    merkleRoot: row.merkleRoot,
    lastEventHash: row.lastEventHash,
    signingKeyId: row.signingKeyId,
    signature: row.signature,
    externalAnchorUri: row.externalAnchorUri,
    anchorReceiptHash: row.anchorReceiptHash,
    anchoredAt: row.anchoredAt.toISOString(),
  });
}

/**
 * PostgreSQL/Drizzle append-only tamper-evident Ledger repository.
 * Uses a tenant-scoped transaction advisory lock so concurrent appends serialize
 * cleanly with strictly contiguous `seq_num` and unbroken `prev_hash` links.
 */
export function createPostgresLedgerRepository(pool: pg.Pool): LedgerRepository {
  return {
    async appendEvent(input: AppendLedgerEventInput): Promise<LedgerEventRecord> {
      const id = crypto.randomUUID();
      const occurredAt = input.occurredAt ?? new Date();
      const metadata = scrubLedgerMetadata(input.metadata);
      return withTenantTransaction(pool, input.tenantId, async ({ db, client }) => {
        await client.query(`SELECT pg_advisory_xact_lock(hashtext('vajra_ledger:' || $1));`, [
          input.tenantId,
        ]);

        const latestRows = await db
          .select({ seqNum: ledgerEvents.seqNum, eventHash: ledgerEvents.eventHash })
          .from(ledgerEvents)
          .where(eq(ledgerEvents.tenantId, input.tenantId))
          .orderBy(desc(ledgerEvents.seqNum))
          .limit(1);
        const latest = latestRows[0];
        const seqNum = latest !== undefined ? latest.seqNum + 1 : 1;
        const prevHash = latest !== undefined ? latest.eventHash : GENESIS_PREV_HASH;

        const eventHash = computeLedgerEventHash({
          id,
          tenantId: input.tenantId,
          seqNum,
          occurredAt: occurredAt.toISOString(),
          requestId: input.requestId ?? null,
          correlationId: input.correlationId,
          traceId: input.traceId ?? null,
          eventType: input.eventType,
          outcome: input.outcome,
          actorType: input.actorType,
          actorId: input.actorId ?? null,
          policyVersion: input.policyVersion ?? null,
          detectorVersion: input.detectorVersion ?? null,
          routerVersion: input.routerVersion ?? null,
          agentVersion: input.agentVersion ?? null,
          prevHash,
          signingKeyId: input.signingKeyId ?? null,
          metadata,
        });

        const inserted = await db
          .insert(ledgerEvents)
          .values({
            id,
            tenantId: input.tenantId,
            seqNum,
            occurredAt,
            requestId: input.requestId ?? null,
            correlationId: input.correlationId,
            traceId: input.traceId ?? null,
            eventType: input.eventType,
            outcome: input.outcome,
            actorType: input.actorType,
            actorId: input.actorId ?? null,
            policyVersion: input.policyVersion ?? null,
            detectorVersion: input.detectorVersion ?? null,
            routerVersion: input.routerVersion ?? null,
            agentVersion: input.agentVersion ?? null,
            prevHash,
            eventHash,
            signingKeyId: input.signingKeyId ?? null,
            metadata,
          })
          .returning();

        const row = inserted[0];
        if (row === undefined) {
          throw new Error('Failed to append ledger event.');
        }
        return mapEvent(row);
      });
    },

    async listEvents(input): Promise<PaginatedLedgerEventsResponse> {
      return withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const whereClause =
          input.afterSeq !== undefined
            ? and(
                eq(ledgerEvents.tenantId, input.tenantId),
                gt(ledgerEvents.seqNum, input.afterSeq),
              )
            : eq(ledgerEvents.tenantId, input.tenantId);

        const rows = await db
          .select()
          .from(ledgerEvents)
          .where(whereClause)
          .orderBy(asc(ledgerEvents.seqNum))
          .limit(input.limit + 1);
        const hasMore = rows.length > input.limit;
        const page = hasMore ? rows.slice(0, input.limit) : rows;
        const last = page[page.length - 1];
        return {
          items: page.map(mapEvent),
          nextAfterSeq: hasMore && last !== undefined ? last.seqNum : null,
          limit: input.limit,
        };
      });
    },

    async listAllEvents(tenantId: string): Promise<LedgerEventRecord[]> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(ledgerEvents)
          .where(eq(ledgerEvents.tenantId, tenantId))
          .orderBy(asc(ledgerEvents.seqNum));
        return rows.map(mapEvent);
      });
    },

    async listEventsInRange(
      tenantId: string,
      fromSeq: number,
      toSeq: number,
    ): Promise<LedgerEventRecord[]> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(ledgerEvents)
          .where(
            and(
              eq(ledgerEvents.tenantId, tenantId),
              gte(ledgerEvents.seqNum, fromSeq),
              lte(ledgerEvents.seqNum, toSeq),
            ),
          )
          .orderBy(asc(ledgerEvents.seqNum));
        return rows.map(mapEvent);
      });
    },

    async recordAnchor(anchor: LedgerAnchorRecord): Promise<LedgerAnchorRecord> {
      const validated = ledgerAnchorRecordSchema.parse(anchor);
      return withTenantTransaction(pool, validated.tenantId, async ({ db }) => {
        const inserted = await db
          .insert(ledgerAnchors)
          .values({
            id: validated.id,
            tenantId: validated.tenantId,
            fromSeq: validated.fromSeq,
            toSeq: validated.toSeq,
            eventCount: validated.eventCount,
            merkleRoot: validated.merkleRoot,
            lastEventHash: validated.lastEventHash,
            signingKeyId: validated.signingKeyId,
            signature: validated.signature,
            externalAnchorUri: validated.externalAnchorUri,
            anchorReceiptHash: validated.anchorReceiptHash,
            anchoredAt: new Date(validated.anchoredAt),
          })
          .returning();
        const row = inserted[0];
        if (row === undefined) {
          throw new Error('Failed to insert ledger anchor.');
        }
        return mapAnchor(row);
      });
    },

    async listAnchors(tenantId: string): Promise<LedgerAnchorRecord[]> {
      return withTenantTransaction(pool, tenantId, async ({ db }) => {
        const rows = await db
          .select()
          .from(ledgerAnchors)
          .where(eq(ledgerAnchors.tenantId, tenantId))
          .orderBy(asc(ledgerAnchors.fromSeq), sql`${ledgerAnchors.toSeq} ASC`);
        return rows.map(mapAnchor);
      });
    },
  };
}

export function createInMemoryLedgerRepository(): LedgerRepository {
  const eventsByTenant = new Map<string, LedgerEventRecord[]>();
  const anchorsByTenant = new Map<string, LedgerAnchorRecord[]>();

  return {
    appendEvent(input: AppendLedgerEventInput): Promise<LedgerEventRecord> {
      const list = eventsByTenant.get(input.tenantId) ?? [];
      const last = list[list.length - 1];
      const seqNum = last !== undefined ? last.seqNum + 1 : 1;
      const prevHash = last !== undefined ? last.eventHash : GENESIS_PREV_HASH;
      const id = crypto.randomUUID();
      const occurredAt = (input.occurredAt ?? new Date()).toISOString();
      const metadata = scrubLedgerMetadata(input.metadata);
      const eventHash = computeLedgerEventHash({
        id,
        tenantId: input.tenantId,
        seqNum,
        occurredAt,
        requestId: input.requestId ?? null,
        correlationId: input.correlationId,
        traceId: input.traceId ?? null,
        eventType: input.eventType,
        outcome: input.outcome,
        actorType: input.actorType,
        actorId: input.actorId ?? null,
        policyVersion: input.policyVersion ?? null,
        detectorVersion: input.detectorVersion ?? null,
        routerVersion: input.routerVersion ?? null,
        agentVersion: input.agentVersion ?? null,
        prevHash,
        signingKeyId: input.signingKeyId ?? null,
        metadata,
      });
      const rec: LedgerEventRecord = {
        id,
        tenantId: input.tenantId,
        seqNum,
        occurredAt,
        requestId: input.requestId ?? null,
        correlationId: input.correlationId,
        traceId: input.traceId ?? null,
        eventType: input.eventType,
        outcome: input.outcome,
        actorType: input.actorType,
        actorId: input.actorId ?? null,
        policyVersion: input.policyVersion ?? null,
        detectorVersion: input.detectorVersion ?? null,
        routerVersion: input.routerVersion ?? null,
        agentVersion: input.agentVersion ?? null,
        prevHash,
        eventHash,
        signingKeyId: input.signingKeyId ?? null,
        metadata,
      };
      list.push(rec);
      eventsByTenant.set(input.tenantId, list);
      return Promise.resolve(structuredClone(rec));
    },

    listEvents(input): Promise<PaginatedLedgerEventsResponse> {
      const list = eventsByTenant.get(input.tenantId) ?? [];
      const filtered =
        input.afterSeq !== undefined ? list.filter((e) => e.seqNum > (input.afterSeq ?? 0)) : list;
      const hasMore = filtered.length > input.limit;
      const page = hasMore ? filtered.slice(0, input.limit) : filtered;
      const last = page[page.length - 1];
      return Promise.resolve({
        items: structuredClone(page),
        nextAfterSeq: hasMore && last !== undefined ? last.seqNum : null,
        limit: input.limit,
      });
    },

    listAllEvents(tenantId: string): Promise<LedgerEventRecord[]> {
      return Promise.resolve(structuredClone(eventsByTenant.get(tenantId) ?? []));
    },

    listEventsInRange(
      tenantId: string,
      fromSeq: number,
      toSeq: number,
    ): Promise<LedgerEventRecord[]> {
      const list = eventsByTenant.get(tenantId) ?? [];
      return Promise.resolve(
        structuredClone(list.filter((e) => e.seqNum >= fromSeq && e.seqNum <= toSeq)),
      );
    },

    recordAnchor(anchor: LedgerAnchorRecord): Promise<LedgerAnchorRecord> {
      const validated = ledgerAnchorRecordSchema.parse(anchor);
      const list = anchorsByTenant.get(validated.tenantId) ?? [];
      list.push(validated);
      anchorsByTenant.set(validated.tenantId, list);
      return Promise.resolve(structuredClone(validated));
    },

    listAnchors(tenantId: string): Promise<LedgerAnchorRecord[]> {
      return Promise.resolve(structuredClone(anchorsByTenant.get(tenantId) ?? []));
    },
  };
}

/**
 * Computes a Merkle root for `[fromSeq, toSeq]`, signs it with an external Ed25519 key,
 * writes it to the retention-locked external anchor sink, and persists the anchor record.
 */
export async function anchorTenantLedgerBatch(input: {
  readonly tenantId: string;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly readRepository: LedgerRepository;
  readonly writeRepository: LedgerRepository;
  readonly signer: LedgerRootSigner;
  readonly anchorSink: ExternalAnchorSink;
}): Promise<LedgerAnchorRecord> {
  const events = await input.readRepository.listEventsInRange(
    input.tenantId,
    input.fromSeq,
    input.toSeq,
  );
  const expectedCount = input.toSeq - input.fromSeq + 1;
  if (events.length !== expectedCount) {
    throw new Error(
      `Cannot anchor incomplete event range [${String(input.fromSeq)}, ${String(input.toSeq)}]: expected ${String(expectedCount)}, found ${String(events.length)}.`,
    );
  }
  const hashes = events.map((e) => e.eventHash);
  const merkleRoot = computeMerkleRoot(hashes);
  const lastEventHash = hashes[hashes.length - 1];
  if (lastEventHash === undefined) {
    throw new Error('Cannot anchor an empty batch.');
  }

  const signature = input.signer.sign({
    tenantId: input.tenantId,
    fromSeq: input.fromSeq,
    toSeq: input.toSeq,
    eventCount: events.length,
    merkleRoot,
    lastEventHash,
    signingKeyId: input.signer.keyId,
  });

  const receipt = await input.anchorSink.writeOnce({
    tenantId: input.tenantId,
    fromSeq: input.fromSeq,
    toSeq: input.toSeq,
    eventCount: events.length,
    merkleRoot,
    lastEventHash,
    signingKeyId: input.signer.keyId,
    signature,
  });

  return input.writeRepository.recordAnchor({
    id: crypto.randomUUID(),
    tenantId: input.tenantId,
    fromSeq: input.fromSeq,
    toSeq: input.toSeq,
    eventCount: events.length,
    merkleRoot,
    lastEventHash,
    signingKeyId: input.signer.keyId,
    signature,
    externalAnchorUri: receipt.anchorUri,
    anchorReceiptHash: receipt.receiptHash,
    anchoredAt: receipt.storedAt,
  });
}
