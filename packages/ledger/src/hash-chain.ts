import crypto from 'node:crypto';
import { GENESIS_PREV_HASH, LEDGER_HASH_PATTERN } from '@vajra/shared-types';

export const LEDGER_HASH_VERSION = 'vajra-ledger-sha256-v1';

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function canonicalizeLedgerValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeLedgerValue);
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      compareCodeUnits(a, b),
    );
    const out: Record<string, unknown> = {};
    for (const [key, item] of entries) {
      if (item !== undefined) {
        out[key] = canonicalizeLedgerValue(item);
      }
    }
    return out;
  }
  return value;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeLedgerValue(value));
}

export interface LedgerHashInput {
  readonly id: string;
  readonly tenantId: string;
  readonly seqNum: number;
  readonly occurredAt: string;
  readonly requestId: string | null;
  readonly correlationId: string;
  readonly traceId: string | null;
  readonly eventType: string;
  readonly outcome: string;
  readonly actorType: 'api_key' | 'member' | 'system' | 'worker';
  readonly actorId: string | null;
  readonly policyVersion: string | null;
  readonly detectorVersion: string | null;
  readonly routerVersion: string | null;
  readonly agentVersion: string | null;
  readonly prevHash: string;
  readonly signingKeyId: string | null;
  readonly metadata: Readonly<Record<string, unknown>>;
}

/**
 * Computes the deterministic SHA-256 hash linking a ledger event to its predecessor.
 * Uses UTF-16 code-unit canonical JSON sorting so hashes stay identical across OS locales.
 */
export function computeLedgerEventHash(input: LedgerHashInput): string {
  if (!LEDGER_HASH_PATTERN.test(input.prevHash)) {
    throw new Error('prevHash must be a 64-char lowercase hex SHA-256 digest.');
  }
  const canonical = canonicalJson({
    hashVersion: LEDGER_HASH_VERSION,
    id: input.id,
    tenantId: input.tenantId,
    seqNum: input.seqNum,
    occurredAt: new Date(input.occurredAt).toISOString(),
    requestId: input.requestId,
    correlationId: input.correlationId,
    traceId: input.traceId,
    eventType: input.eventType,
    outcome: input.outcome,
    actorType: input.actorType,
    actorId: input.actorId,
    policyVersion: input.policyVersion,
    detectorVersion: input.detectorVersion,
    routerVersion: input.routerVersion,
    agentVersion: input.agentVersion,
    prevHash: input.prevHash,
    signingKeyId: input.signingKeyId,
    metadata: input.metadata,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export { GENESIS_PREV_HASH };
