import crypto from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AnchorImmutabilityError,
  assertProductionAnchorSink,
  createInMemoryLedgerRepository,
  createInMemoryWormAnchorSink,
  createLedgerRootSigner,
  createLocalFileWormAnchorSink,
  InsecureAnchorSinkError,
  runTenantAnchorCycle,
  verifyAnchorContinuity,
  verifyLedgerIntegrity,
} from '@vajra/ledger';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';

function makeSigner() {
  const pair = crypto.generateKeyPairSync('ed25519');
  return createLedgerRootSigner({
    keyId: 'anchor-k1',
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  });
}

describe('Ledger durable anchoring lifecycle, continuity, and environment guards', () => {
  it('refuses in-memory and local-fs dev sinks in staging and production', () => {
    const mem = createInMemoryWormAnchorSink();
    expect(() => {
      assertProductionAnchorSink(mem, 'production');
    }).toThrow(InsecureAnchorSinkError);
    expect(() => {
      assertProductionAnchorSink(mem, 'staging');
    }).toThrow(InsecureAnchorSinkError);
    expect(() => {
      assertProductionAnchorSink(mem, 'development');
    }).not.toThrow();

    const fsSink = createLocalFileWormAnchorSink({ directory: os.tmpdir() });
    expect(() => {
      assertProductionAnchorSink(fsSink, 'production');
    }).toThrow(InsecureAnchorSinkError);
  });

  it('persists durable write-once receipts via local-fs adapter and rejects overwrites', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'vajra-worm-'));
    try {
      const sink = createLocalFileWormAnchorSink({ directory: dir });
      const receipt = await sink.writeOnce({
        tenantId: TENANT_A,
        fromSeq: 1,
        toSeq: 2,
        eventCount: 2,
        merkleRoot: 'a'.repeat(64),
        lastEventHash: 'b'.repeat(64),
        signingKeyId: 'anchor-k1',
        signature: 'sig',
      });
      const fetched = await sink.getByUri(receipt.anchorUri);
      expect(fetched?.receiptHash).toBe(receipt.receiptHash);
      await expect(
        sink.writeOnce({
          tenantId: TENANT_A,
          fromSeq: 1,
          toSeq: 2,
          eventCount: 2,
          merkleRoot: 'c'.repeat(64),
          lastEventHash: 'd'.repeat(64),
          signingKeyId: 'anchor-k1',
          signature: 'sig2',
        }),
      ).rejects.toThrow(AnchorImmutabilityError);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('detects sequence gaps and overlapping anchor ranges', () => {
    const mk = (fromSeq: number, toSeq: number) => ({
      id: crypto.randomUUID(),
      tenantId: TENANT_A,
      fromSeq,
      toSeq,
      eventCount: toSeq - fromSeq + 1,
      merkleRoot: 'a'.repeat(64),
      lastEventHash: 'b'.repeat(64),
      signingKeyId: 'k1',
      signature: 's',
      externalAnchorUri: `worm://dev/${String(fromSeq)}-${String(toSeq)}`,
      anchorReceiptHash: 'c'.repeat(64),
      anchoredAt: new Date().toISOString(),
    });
    expect(verifyAnchorContinuity([mk(1, 3), mk(4, 6)]).continuous).toBe(true);
    expect(verifyAnchorContinuity([mk(1, 2), mk(4, 6)]).gaps).toEqual(['missing_range:3-3']);
    expect(verifyAnchorContinuity([mk(1, 3), mk(3, 5)]).gaps).toEqual(['overlap_or_duplicate:3-5']);
  });

  it('runs idempotent scheduled anchor cycles per tenant and handles sink failures safely', async () => {
    const ledger = createInMemoryLedgerRepository();
    const sink = createInMemoryWormAnchorSink();
    const signer = makeSigner();

    // Idle when no events exist.
    const idle = await runTenantAnchorCycle({
      tenantId: TENANT_A,
      readRepository: ledger,
      writeRepository: ledger,
      signer,
      anchorSink: sink,
    });
    expect(idle.status).toBe('idle');

    for (let i = 0; i < 3; i += 1) {
      await ledger.appendEvent({
        tenantId: TENANT_A,
        correlationId: `c-${String(i)}`,
        eventType: 'request.completed',
        outcome: 'ok',
        actorType: 'api_key',
      });
    }
    await ledger.appendEvent({
      tenantId: TENANT_B,
      correlationId: 'cb-1',
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key',
    });

    const c1 = await runTenantAnchorCycle({
      tenantId: TENANT_A,
      readRepository: ledger,
      writeRepository: ledger,
      signer,
      anchorSink: sink,
    });
    expect(c1.status).toBe('anchored');
    expect(c1.anchoredFromSeq).toBe(1);
    expect(c1.anchoredToSeq).toBe(3);

    // Repeating cycle is idempotent (idle).
    const c2 = await runTenantAnchorCycle({
      tenantId: TENANT_A,
      readRepository: ledger,
      writeRepository: ledger,
      signer,
      anchorSink: sink,
    });
    expect(c2.status).toBe('idle');

    // Tenant B unaffected.
    expect((await ledger.listAnchors(TENANT_B)).length).toBe(0);

    // Failing sink does not throw or corrupt Ledger.
    await ledger.appendEvent({
      tenantId: TENANT_A,
      correlationId: 'c-fail',
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key',
    });
    const failed = await runTenantAnchorCycle({
      tenantId: TENANT_A,
      readRepository: ledger,
      writeRepository: ledger,
      signer,
      anchorSink: {
        sinkId: 'failing-dev',
        writeOnce: () => Promise.reject(new Error('s3_timeout')),
        getByUri: () => Promise.resolve(null),
      },
    });
    expect(failed.status).toBe('failed');
    expect(
      (
        await verifyLedgerIntegrity({
          events: await ledger.listAllEvents(TENANT_A),
          anchors: await ledger.listAnchors(TENANT_A),
          anchorSink: sink,
        })
      ).intact,
    ).toBe(true);
  });
});
