import type {
  LedgerAnchorRecord,
  LedgerEventRecord,
  LedgerVerifyResponse,
  LedgerViolation,
} from '@vajra/shared-types';
import type { ExternalAnchorSink } from './anchor-sink.js';
import { computeLedgerEventHash, GENESIS_PREV_HASH } from './hash-chain.js';
import { computeMerkleRoot } from './merkle.js';
import type { LedgerRootVerifier } from './signing.js';

export interface VerifyLedgerOptions {
  readonly events: readonly LedgerEventRecord[];
  readonly anchors: readonly LedgerAnchorRecord[];
  readonly rootVerifier?: LedgerRootVerifier | undefined;
  readonly anchorSink?: ExternalAnchorSink | undefined;
}

function failResult(
  verifiedEventCount: number,
  verifiedAnchorCount: number,
  lastEventHash: string | null,
  signaturesChecked: boolean,
  externalAnchorsChecked: boolean,
  firstViolation: LedgerViolation,
): LedgerVerifyResponse {
  return {
    status: 'tampered',
    intact: false,
    tamperModel: 'tamper_evident',
    verifiedEventCount,
    verifiedAnchorCount,
    lastEventHash,
    externalAnchorsChecked,
    signaturesChecked,
    firstViolation,
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * Verifies a tenant's hash-chained ledger events, Ed25519-signed Merkle anchors,
 * and external retention-locked anchor receipts.
 * Note: detects tampering after the fact (**tamper-evident**, not tamper-proof).
 */
export async function verifyLedgerIntegrity(
  options: VerifyLedgerOptions,
): Promise<LedgerVerifyResponse> {
  const ordered = [...options.events].sort((a, b) => a.seqNum - b.seqNum);
  const bySeq = new Map<number, LedgerEventRecord>();

  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_PREV_HASH;
  let verifiedEventCount = 0;
  let lastEventHash: string | null = null;
  const signaturesChecked = options.rootVerifier !== undefined;
  const externalAnchorsChecked = options.anchorSink !== undefined;

  for (const ev of ordered) {
    if (ev.seqNum !== expectedSeq) {
      return failResult(
        verifiedEventCount,
        0,
        lastEventHash,
        signaturesChecked,
        externalAnchorsChecked,
        {
          code: 'sequence_gap_or_duplicate',
          seqNum: ev.seqNum,
          anchorId: null,
          message: `Expected sequence ${String(expectedSeq)} but observed ${String(ev.seqNum)}.`,
        },
      );
    }
    if (ev.prevHash !== expectedPrevHash) {
      return failResult(
        verifiedEventCount,
        0,
        lastEventHash,
        signaturesChecked,
        externalAnchorsChecked,
        {
          code: 'prev_hash_mismatch',
          seqNum: ev.seqNum,
          anchorId: null,
          message: `prevHash link broken at sequence ${String(ev.seqNum)}.`,
        },
      );
    }
    const recomputed = computeLedgerEventHash({
      id: ev.id,
      tenantId: ev.tenantId,
      seqNum: ev.seqNum,
      occurredAt: ev.occurredAt,
      requestId: ev.requestId,
      correlationId: ev.correlationId,
      traceId: ev.traceId,
      eventType: ev.eventType,
      outcome: ev.outcome,
      actorType: ev.actorType,
      actorId: ev.actorId,
      policyVersion: ev.policyVersion,
      detectorVersion: ev.detectorVersion,
      routerVersion: ev.routerVersion,
      agentVersion: ev.agentVersion,
      prevHash: ev.prevHash,
      signingKeyId: ev.signingKeyId,
      metadata: ev.metadata,
    });
    if (recomputed !== ev.eventHash) {
      return failResult(
        verifiedEventCount,
        0,
        lastEventHash,
        signaturesChecked,
        externalAnchorsChecked,
        {
          code: 'event_hash_mismatch',
          seqNum: ev.seqNum,
          anchorId: null,
          message: `eventHash digest mismatch at sequence ${String(ev.seqNum)}.`,
        },
      );
    }

    bySeq.set(ev.seqNum, ev);
    expectedPrevHash = ev.eventHash;
    lastEventHash = ev.eventHash;
    expectedSeq += 1;
    verifiedEventCount += 1;
  }

  let verifiedAnchorCount = 0;
  let expectedAnchorStart = 1;
  for (const anchor of [...options.anchors].sort((a, b) => a.fromSeq - b.fromSeq)) {
    if (
      anchor.fromSeq !== expectedAnchorStart ||
      anchor.toSeq - anchor.fromSeq + 1 !== anchor.eventCount
    ) {
      return failResult(
        verifiedEventCount,
        verifiedAnchorCount,
        lastEventHash,
        signaturesChecked,
        externalAnchorsChecked,
        {
          code: 'anchor_range_missing_events',
          seqNum: expectedAnchorStart,
          anchorId: anchor.id,
          message: 'Anchor ranges must be contiguous with an exact event count.',
        },
      );
    }
    expectedAnchorStart = anchor.toSeq + 1;
    const rangeHashes: string[] = [];
    for (let s = anchor.fromSeq; s <= anchor.toSeq; s += 1) {
      const ev = bySeq.get(s);
      if (ev === undefined) {
        return failResult(
          verifiedEventCount,
          verifiedAnchorCount,
          lastEventHash,
          signaturesChecked,
          externalAnchorsChecked,
          {
            code: 'anchor_range_missing_events',
            seqNum: s,
            anchorId: anchor.id,
            message: `Anchor range [${String(anchor.fromSeq)}, ${String(anchor.toSeq)}] missing event ${String(s)}.`,
          },
        );
      }
      rangeHashes.push(ev.eventHash);
    }

    const expectedRoot = computeMerkleRoot(rangeHashes);
    if (expectedRoot !== anchor.merkleRoot) {
      return failResult(
        verifiedEventCount,
        verifiedAnchorCount,
        lastEventHash,
        signaturesChecked,
        externalAnchorsChecked,
        {
          code: 'anchor_merkle_root_mismatch',
          seqNum: anchor.toSeq,
          anchorId: anchor.id,
          message: `Merkle root mismatch for anchor covering [${String(anchor.fromSeq)}, ${String(anchor.toSeq)}].`,
        },
      );
    }

    const lastInRange = rangeHashes[rangeHashes.length - 1];
    if (lastInRange !== anchor.lastEventHash) {
      return failResult(
        verifiedEventCount,
        verifiedAnchorCount,
        lastEventHash,
        signaturesChecked,
        externalAnchorsChecked,
        {
          code: 'anchor_last_hash_mismatch',
          seqNum: anchor.toSeq,
          anchorId: anchor.id,
          message: 'Anchor lastEventHash does not match the chain tip in range.',
        },
      );
    }

    if (options.rootVerifier !== undefined) {
      if (!options.rootVerifier.hasKey(anchor.signingKeyId)) {
        return failResult(
          verifiedEventCount,
          verifiedAnchorCount,
          lastEventHash,
          signaturesChecked,
          externalAnchorsChecked,
          {
            code: 'anchor_key_unknown',
            seqNum: anchor.toSeq,
            anchorId: anchor.id,
            message: `Unknown anchor signingKeyId: ${anchor.signingKeyId}.`,
          },
        );
      }
      const sigOk = options.rootVerifier.verify(
        {
          tenantId: anchor.tenantId,
          fromSeq: anchor.fromSeq,
          toSeq: anchor.toSeq,
          eventCount: anchor.eventCount,
          merkleRoot: anchor.merkleRoot,
          lastEventHash: anchor.lastEventHash,
          signingKeyId: anchor.signingKeyId,
        },
        anchor.signature,
      );
      if (!sigOk) {
        return failResult(
          verifiedEventCount,
          verifiedAnchorCount,
          lastEventHash,
          signaturesChecked,
          externalAnchorsChecked,
          {
            code: 'anchor_signature_invalid',
            seqNum: anchor.toSeq,
            anchorId: anchor.id,
            message: 'Anchor Ed25519 signature failed verification.',
          },
        );
      }
    }

    if (options.anchorSink !== undefined) {
      const receipt = await options.anchorSink.getByUri(anchor.externalAnchorUri);
      if (receipt === null) {
        return failResult(
          verifiedEventCount,
          verifiedAnchorCount,
          lastEventHash,
          signaturesChecked,
          externalAnchorsChecked,
          {
            code: 'external_anchor_missing',
            seqNum: anchor.toSeq,
            anchorId: anchor.id,
            message: `External WORM anchor missing: ${anchor.externalAnchorUri}.`,
          },
        );
      }
      if (
        receipt.anchorUri !== anchor.externalAnchorUri ||
        receipt.signingKeyId !== anchor.signingKeyId ||
        receipt.tenantId !== anchor.tenantId ||
        receipt.fromSeq !== anchor.fromSeq ||
        receipt.toSeq !== anchor.toSeq ||
        receipt.merkleRoot !== anchor.merkleRoot ||
        receipt.lastEventHash !== anchor.lastEventHash ||
        receipt.signature !== anchor.signature ||
        receipt.receiptHash !== anchor.anchorReceiptHash
      ) {
        return failResult(
          verifiedEventCount,
          verifiedAnchorCount,
          lastEventHash,
          signaturesChecked,
          externalAnchorsChecked,
          {
            code: 'external_anchor_mismatch',
            seqNum: anchor.toSeq,
            anchorId: anchor.id,
            message: 'Database anchor row diverges from external retention-locked anchor receipt.',
          },
        );
      }
    }

    verifiedAnchorCount += 1;
  }

  return {
    status: 'intact',
    intact: true,
    tamperModel: 'tamper_evident',
    verifiedEventCount,
    verifiedAnchorCount,
    lastEventHash,
    externalAnchorsChecked,
    signaturesChecked,
    firstViolation: null,
    verifiedAt: new Date().toISOString(),
  };
}
