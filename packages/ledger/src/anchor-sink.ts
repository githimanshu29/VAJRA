import crypto from 'node:crypto';
import { mkdir, open, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { LedgerAnchorRecord } from '@vajra/shared-types';
import { canonicalJson } from './hash-chain.js';
import { anchorTenantLedgerBatch, type LedgerRepository } from './repository.js';
import type { LedgerRootSigner } from './signing.js';

export interface ExternalAnchorReceipt {
  readonly anchorUri: string;
  readonly receiptHash: string;
  readonly storedAt: string;
  readonly merkleRoot: string;
  readonly lastEventHash: string;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly signingKeyId: string;
  readonly signature: string;
  readonly tenantId: string;
}

export interface AnchorWriteInput {
  readonly tenantId: string;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly eventCount: number;
  readonly merkleRoot: string;
  readonly lastEventHash: string;
  readonly signingKeyId: string;
  readonly signature: string;
}

export interface ExternalAnchorSink {
  readonly sinkId: string;
  /** True only for independently administered retention-locked storage (e.g. S3 Object Lock Compliance Mode). */
  readonly productionWorthy?: boolean | undefined;
  writeOnce(input: AnchorWriteInput): Promise<ExternalAnchorReceipt>;
  getByUri(anchorUri: string): Promise<ExternalAnchorReceipt | null>;
}

export class AnchorImmutabilityError extends Error {
  constructor(anchorUri: string) {
    super(`WORM anchor already exists and cannot be overwritten: ${anchorUri}`);
    this.name = 'AnchorImmutabilityError';
  }
}

export class InsecureAnchorSinkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InsecureAnchorSinkError';
  }
}

const DEV_ONLY_SINKS = new Set(['in-memory-worm-dev', 'local-fs-worm-dev']);

/**
 * Fails closed in `staging` or `production` if configured with an in-memory or local-filesystem
 * development anchor sink instead of an independently controlled retention-locked store.
 */
export function assertProductionAnchorSink(
  sink: ExternalAnchorSink,
  vajraEnv: string | undefined,
): void {
  const normalized = (vajraEnv ?? '').trim().toLowerCase();
  if (normalized === 'production' || normalized === 'staging') {
    if (DEV_ONLY_SINKS.has(sink.sinkId) || sink.productionWorthy !== true) {
      throw new InsecureAnchorSinkError(
        `Anchor sink "${sink.sinkId}" is NOT permitted in VAJRA_ENV="${normalized}". Configure an independently administered WORM sink (e.g. S3 Object Lock Compliance Mode).`,
      );
    }
  }
}

export function computeAnchorReceiptHash(input: AnchorWriteInput): string {
  return crypto.createHash('sha256').update(canonicalJson(input), 'utf8').digest('hex');
}

/**
 * In-memory write-once sink for unit/integration tests ONLY. Never allowed in staging/production.
 */
export function createInMemoryWormAnchorSink(): ExternalAnchorSink {
  const store = new Map<string, ExternalAnchorReceipt>();
  return {
    sinkId: 'in-memory-worm-dev',
    productionWorthy: false,
    writeOnce(input: AnchorWriteInput): Promise<ExternalAnchorReceipt> {
      const anchorUri = `worm://vajra-dev/${input.tenantId}/${String(input.fromSeq)}-${String(input.toSeq)}`;
      if (store.has(anchorUri)) {
        return Promise.reject(new AnchorImmutabilityError(anchorUri));
      }
      const receipt: ExternalAnchorReceipt = Object.freeze({
        anchorUri,
        receiptHash: computeAnchorReceiptHash(input),
        storedAt: new Date().toISOString(),
        tenantId: input.tenantId,
        fromSeq: input.fromSeq,
        toSeq: input.toSeq,
        merkleRoot: input.merkleRoot,
        lastEventHash: input.lastEventHash,
        signingKeyId: input.signingKeyId,
        signature: input.signature,
      });
      store.set(anchorUri, receipt);
      return Promise.resolve(receipt);
    },
    getByUri(anchorUri: string): Promise<ExternalAnchorReceipt | null> {
      return Promise.resolve(store.get(anchorUri) ?? null);
    },
  };
}

/**
 * Local filesystem write-once (`O_EXCL` / `wx`) anchor adapter for local durability testing ONLY.
 * Explicitly NOT independently administered retention-locked storage (rejected in staging/production).
 */
export function createLocalFileWormAnchorSink(options: {
  readonly directory: string;
}): ExternalAnchorSink {
  const baseDir = path.resolve(options.directory);

  const safePath = (tenantId: string, fromSeq: number, toSeq: number): string => {
    if (!/^[a-f0-9-]{36}$/i.test(tenantId)) {
      throw new Error('Invalid tenantId for filesystem anchor path.');
    }
    return path.join(baseDir, tenantId, `${String(fromSeq)}-${String(toSeq)}.json`);
  };

  const parseUri = (anchorUri: string): string | null => {
    const prefix = 'worm-file://vajra-dev/';
    if (!anchorUri.startsWith(prefix)) return null;
    const rel = anchorUri.slice(prefix.length);
    const parts = rel.split('/');
    if (parts.length !== 2) return null;
    const [tenantId, range] = parts;
    if (!tenantId || !range) return null;
    const m = /^(\d+)-(\d+)$/.exec(range);
    if (!m || !m[1] || !m[2]) return null;
    return safePath(tenantId, Number(m[1]), Number(m[2]));
  };

  return {
    sinkId: 'local-fs-worm-dev',
    productionWorthy: false,
    async writeOnce(input: AnchorWriteInput): Promise<ExternalAnchorReceipt> {
      const target = safePath(input.tenantId, input.fromSeq, input.toSeq);
      const anchorUri = `worm-file://vajra-dev/${input.tenantId}/${String(input.fromSeq)}-${String(input.toSeq)}`;
      await mkdir(path.dirname(target), { recursive: true });
      const receipt: ExternalAnchorReceipt = Object.freeze({
        anchorUri,
        receiptHash: computeAnchorReceiptHash(input),
        storedAt: new Date().toISOString(),
        tenantId: input.tenantId,
        fromSeq: input.fromSeq,
        toSeq: input.toSeq,
        merkleRoot: input.merkleRoot,
        lastEventHash: input.lastEventHash,
        signingKeyId: input.signingKeyId,
        signature: input.signature,
      });
      try {
        const handle = await open(target, 'wx');
        try {
          await handle.writeFile(JSON.stringify(receipt, null, 2), 'utf8');
        } finally {
          await handle.close();
        }
      } catch (err) {
        if (typeof err === 'object' && err !== null && 'code' in err && err.code === 'EEXIST') {
          throw new AnchorImmutabilityError(anchorUri);
        }
        throw err;
      }
      return receipt;
    },
    async getByUri(anchorUri: string): Promise<ExternalAnchorReceipt | null> {
      const target = parseUri(anchorUri);
      if (target === null) return null;
      try {
        const content = await readFile(target, 'utf8');
        return JSON.parse(content) as ExternalAnchorReceipt;
      } catch (err) {
        if (typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT') {
          return null;
        }
        throw err;
      }
    },
  };
}

export interface AnchorContinuityResult {
  readonly continuous: boolean;
  readonly gaps: readonly string[];
  readonly lastAnchoredSeq: number;
}

/**
 * Verifies tenant anchor ranges start at seq 1 with zero gaps, overlaps, or duplicates.
 */
export function verifyAnchorContinuity(
  anchors: readonly LedgerAnchorRecord[],
): AnchorContinuityResult {
  if (anchors.length === 0) {
    return { continuous: true, gaps: [], lastAnchoredSeq: 0 };
  }
  const sorted = [...anchors].sort((a, b) => a.fromSeq - b.fromSeq || a.toSeq - b.toSeq);
  const gaps: string[] = [];
  let expectedFrom = 1;
  let lastAnchoredSeq = 0;

  for (const anchor of sorted) {
    if (anchor.fromSeq > expectedFrom) {
      gaps.push(`missing_range:${String(expectedFrom)}-${String(anchor.fromSeq - 1)}`);
    } else if (anchor.fromSeq < expectedFrom) {
      gaps.push(`overlap_or_duplicate:${String(anchor.fromSeq)}-${String(anchor.toSeq)}`);
    }
    if (anchor.toSeq > lastAnchoredSeq) {
      lastAnchoredSeq = anchor.toSeq;
    }
    expectedFrom = Math.max(expectedFrom, anchor.toSeq + 1);
  }

  return { continuous: gaps.length === 0, gaps, lastAnchoredSeq };
}

export interface AnchorCycleResult {
  readonly status: 'anchored' | 'idle' | 'failed';
  readonly tenantId: string;
  readonly anchoredFromSeq: number | null;
  readonly anchoredToSeq: number | null;
  readonly lagEvents: number;
  readonly errorCode: string | null;
}

/**
 * Executes one idempotent anchoring cycle for a tenant:
 * - Reads existing anchors to find `lastAnchoredSeq`.
 * - Anchors up to `maxBatchSize` contiguous unanchored events starting at `lastAnchoredSeq + 1`.
 * - Fails safely without corrupting Ledger if the external sink rejects or times out.
 *
 * Documented limitation: anchoring strengthens tamper detection for *anchored* history,
 * but does NOT prevent a compromised gateway from forging chain-valid events between cycles.
 */
export async function runTenantAnchorCycle(input: {
  readonly tenantId: string;
  readonly readRepository: LedgerRepository;
  readonly writeRepository: LedgerRepository;
  readonly signer: LedgerRootSigner;
  readonly anchorSink: ExternalAnchorSink;
  readonly vajraEnv?: string | undefined;
  readonly maxBatchSize?: number | undefined;
}): Promise<AnchorCycleResult> {
  assertProductionAnchorSink(input.anchorSink, input.vajraEnv);
  const maxBatch = Math.max(1, Math.min(10_000, Math.trunc(input.maxBatchSize ?? 500)));

  try {
    const existingAnchors = await input.readRepository.listAnchors(input.tenantId);
    const continuity = verifyAnchorContinuity(existingAnchors);
    if (!continuity.continuous)
      return {
        status: 'failed',
        tenantId: input.tenantId,
        anchoredFromSeq: null,
        anchoredToSeq: null,
        lagEvents: 0,
        errorCode: 'noncontiguous_anchor_history',
      };
    const fromSeq = continuity.lastAnchoredSeq + 1;
    const page = await input.readRepository.listEvents({
      tenantId: input.tenantId,
      limit: maxBatch,
      afterSeq: continuity.lastAnchoredSeq,
    });
    if (page.items.length === 0) {
      return {
        status: 'idle',
        tenantId: input.tenantId,
        anchoredFromSeq: null,
        anchoredToSeq: null,
        lagEvents: 0,
        errorCode: null,
      };
    }
    const lastItem = page.items[page.items.length - 1];
    if (lastItem === undefined) {
      return {
        status: 'idle',
        tenantId: input.tenantId,
        anchoredFromSeq: null,
        anchoredToSeq: null,
        lagEvents: 0,
        errorCode: null,
      };
    }
    await anchorTenantLedgerBatch({
      tenantId: input.tenantId,
      fromSeq,
      toSeq: lastItem.seqNum,
      readRepository: input.readRepository,
      writeRepository: input.writeRepository,
      signer: input.signer,
      anchorSink: input.anchorSink,
    });
    return {
      status: 'anchored',
      tenantId: input.tenantId,
      anchoredFromSeq: fromSeq,
      anchoredToSeq: lastItem.seqNum,
      lagEvents: page.nextAfterSeq !== null ? 1 : 0,
      errorCode: null,
    };
  } catch (err) {
    return {
      status: 'failed',
      tenantId: input.tenantId,
      anchoredFromSeq: null,
      anchoredToSeq: null,
      lagEvents: 0,
      errorCode: err instanceof Error ? err.name : 'anchor_cycle_error',
    };
  }
}
