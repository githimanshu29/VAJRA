import { z } from 'zod';
import { actorTypeSchema } from './sentinel.js';

export const LEDGER_HASH_PATTERN = /^[a-f0-9]{64}$/;
export const GENESIS_PREV_HASH = '0'.repeat(64);

export const ledgerEventRecordSchema = z.strictObject({
  id: z.uuid(),
  tenantId: z.uuid(),
  seqNum: z.number().int().min(1),
  occurredAt: z.iso.datetime(),
  requestId: z.uuid().nullable(),
  correlationId: z.string().min(1).max(128),
  traceId: z
    .string()
    .regex(/^[a-f0-9]{32}$/)
    .nullable(),
  eventType: z.string().min(1).max(128),
  outcome: z.string().min(1).max(128),
  actorType: actorTypeSchema,
  actorId: z.uuid().nullable(),
  policyVersion: z.string().max(128).nullable(),
  detectorVersion: z.string().max(128).nullable(),
  routerVersion: z.string().max(128).nullable(),
  agentVersion: z.string().max(128).nullable(),
  prevHash: z.string().regex(LEDGER_HASH_PATTERN),
  eventHash: z.string().regex(LEDGER_HASH_PATTERN),
  signingKeyId: z.string().max(128).nullable(),
  metadata: z.record(z.string(), z.unknown()),
});
export type LedgerEventRecord = z.infer<typeof ledgerEventRecordSchema>;

export const ledgerAnchorRecordSchema = z.strictObject({
  id: z.uuid(),
  tenantId: z.uuid(),
  fromSeq: z.number().int().min(1),
  toSeq: z.number().int().min(1),
  eventCount: z.number().int().min(1),
  merkleRoot: z.string().regex(LEDGER_HASH_PATTERN),
  lastEventHash: z.string().regex(LEDGER_HASH_PATTERN),
  signingKeyId: z.string().min(1).max(128),
  signature: z.string().min(1),
  externalAnchorUri: z.string().min(1).max(512),
  anchorReceiptHash: z.string().regex(LEDGER_HASH_PATTERN),
  anchoredAt: z.iso.datetime(),
});
export type LedgerAnchorRecord = z.infer<typeof ledgerAnchorRecordSchema>;

export const ledgerViolationSchema = z.strictObject({
  code: z.enum([
    'sequence_gap_or_duplicate',
    'prev_hash_mismatch',
    'event_hash_mismatch',
    'anchor_range_missing_events',
    'anchor_merkle_root_mismatch',
    'anchor_last_hash_mismatch',
    'anchor_signature_invalid',
    'anchor_key_unknown',
    'external_anchor_missing',
    'external_anchor_mismatch',
  ]),
  seqNum: z.number().int().min(1).nullable(),
  anchorId: z.uuid().nullable(),
  message: z.string().min(1),
});
export type LedgerViolation = z.infer<typeof ledgerViolationSchema>;

export const ledgerVerifyResponseSchema = z.strictObject({
  status: z.enum(['intact', 'tampered']),
  intact: z.boolean(),
  tamperModel: z.literal('tamper_evident'),
  verifiedEventCount: z.number().int().min(0),
  verifiedAnchorCount: z.number().int().min(0),
  lastEventHash: z.string().regex(LEDGER_HASH_PATTERN).nullable(),
  externalAnchorsChecked: z.boolean(),
  signaturesChecked: z.boolean(),
  firstViolation: ledgerViolationSchema.nullable(),
  verifiedAt: z.iso.datetime(),
});
export type LedgerVerifyResponse = z.infer<typeof ledgerVerifyResponseSchema>;

export const ledgerEventsQuerySchema = z.strictObject({
  limit: z.coerce.number().int().min(1).max(100).default(25),
  afterSeq: z.coerce.number().int().min(0).optional(),
});
export type LedgerEventsQuery = z.infer<typeof ledgerEventsQuerySchema>;

export const paginatedLedgerEventsResponseSchema = z.strictObject({
  items: z.array(ledgerEventRecordSchema),
  nextAfterSeq: z.number().int().min(1).nullable(),
  limit: z.number().int().min(1).max(100),
});
export type PaginatedLedgerEventsResponse = z.infer<typeof paginatedLedgerEventsResponseSchema>;
