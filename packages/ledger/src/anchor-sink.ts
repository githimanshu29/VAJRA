import crypto from 'node:crypto';
import { canonicalJson } from './hash-chain.js';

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
  writeOnce(input: AnchorWriteInput): Promise<ExternalAnchorReceipt>;
  getByUri(anchorUri: string): Promise<ExternalAnchorReceipt | null>;
}

export class AnchorImmutabilityError extends Error {
  constructor(anchorUri: string) {
    super(`WORM anchor already exists and cannot be overwritten: ${anchorUri}`);
    this.name = 'AnchorImmutabilityError';
  }
}

export function computeAnchorReceiptHash(input: AnchorWriteInput): string {
  return crypto.createHash('sha256').update(canonicalJson(input), 'utf8').digest('hex');
}

/**
 * In-memory write-once (WORM-like) external anchor sink for local development and tests.
 * Refuses overwrites and exposes no delete/update method.
 * Production deployments must swap in independently administered retention-locked storage
 * (for example S3 Object Lock Compliance Mode or GCS Bucket Lock) outside DB admin credentials.
 */
export function createInMemoryWormAnchorSink(): ExternalAnchorSink {
  const store = new Map<string, ExternalAnchorReceipt>();
  return {
    sinkId: 'in-memory-worm-dev',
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
