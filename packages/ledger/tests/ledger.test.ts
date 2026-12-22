import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  AnchorImmutabilityError,
  anchorTenantLedgerBatch,
  computeLedgerEventHash,
  computeMerkleRoot,
  createInMemoryLedgerRepository,
  createInMemoryWormAnchorSink,
  createLedgerRootSigner,
  createLedgerRootVerifier,
  GENESIS_PREV_HASH,
  verifyLedgerIntegrity,
} from '@vajra/ledger';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const REQ_1 = 'aaaa1111-1111-4111-8111-111111111111';

describe('@vajra/ledger hash-chain, Merkle tree, Ed25519 signing, and tamper detection', () => {
  const edPair = crypto.generateKeyPairSync('ed25519');
  const privateKeyPem = edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = edPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();

  it('produces locale-independent canonical event hashes and domain-separated Merkle roots', () => {
    const base = {
      id: '11111111-2222-4333-8444-555555555555',
      tenantId: TENANT_A,
      seqNum: 1,
      occurredAt: '2026-12-22T00:00:00.000Z',
      requestId: REQ_1,
      correlationId: 'corr-1',
      traceId: 'a'.repeat(32),
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key' as const,
      actorId: '22222222-2222-4222-8222-222222222222',
      policyVersion: 'v1',
      detectorVersion: '0.4.0',
      routerVersion: 'deterministic_fast_path',
      agentVersion: null,
      prevHash: GENESIS_PREV_HASH,
      signingKeyId: null,
    };

    const h1 = computeLedgerEventHash({ ...base, metadata: { b: 2, a: 1 } });
    const h2 = computeLedgerEventHash({ ...base, metadata: { a: 1, b: 2 } });
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[a-f0-9]{64}$/);

    const root1 = computeMerkleRoot([h1]);
    const root2 = computeMerkleRoot([h1, h2]);
    expect(root1).not.toBe(h1);
    expect(root2).not.toBe(root1);
  });

  it('verifies intact chains + WORM anchors, scrubs sensitive metadata, and catches every tamper class', async () => {
    const repo = createInMemoryLedgerRepository();
    const sink = createInMemoryWormAnchorSink();
    const signer = createLedgerRootSigner({ keyId: 'ledger-k1', privateKeyPem });
    const verifier = createLedgerRootVerifier({ publicKeysByKeyId: { 'ledger-k1': publicKeyPem } });

    const e1 = await repo.appendEvent({
      tenantId: TENANT_A,
      requestId: REQ_1,
      correlationId: 'c1',
      eventType: 'warden.blocked',
      outcome: 'BLOCK',
      actorType: 'api_key',
      policyVersion: 'v1',
      metadata: { prompt: 'MUST_BE_SCRUBBED', safeCode: 'policy_blocked' },
    });
    expect(e1.metadata['prompt']).toBe('[REDACTED]');
    expect(e1.metadata['safeCode']).toBe('policy_blocked');

    await repo.appendEvent({
      tenantId: TENANT_A,
      correlationId: 'c2',
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key',
      policyVersion: 'v1',
    });
    await repo.appendEvent({
      tenantId: TENANT_A,
      correlationId: 'c3',
      eventType: 'request.completed',
      outcome: 'ok_output_redacted',
      actorType: 'api_key',
      policyVersion: 'v1',
    });

    const anchor = await anchorTenantLedgerBatch({
      tenantId: TENANT_A,
      fromSeq: 1,
      toSeq: 3,
      readRepository: repo,
      writeRepository: repo,
      signer,
      anchorSink: sink,
    });

    // External WORM sink rejects overwrite.
    await expect(
      sink.writeOnce({
        tenantId: TENANT_A,
        fromSeq: 1,
        toSeq: 3,
        eventCount: 3,
        merkleRoot: anchor.merkleRoot,
        lastEventHash: anchor.lastEventHash,
        signingKeyId: anchor.signingKeyId,
        signature: anchor.signature,
      }),
    ).rejects.toBeInstanceOf(AnchorImmutabilityError);

    const events = await repo.listAllEvents(TENANT_A);
    const anchors = await repo.listAnchors(TENANT_A);

    const ok = await verifyLedgerIntegrity({
      events,
      anchors,
      rootVerifier: verifier,
      anchorSink: sink,
    });
    expect(ok.intact).toBe(true);
    expect(ok.status).toBe('intact');
    expect(ok.verifiedEventCount).toBe(3);
    expect(ok.verifiedAnchorCount).toBe(1);
    expect(ok.tamperModel).toBe('tamper_evident');

    // Tamper 1: mutate event outcome.
    const mutated = events.map((e, i) => (i === 1 ? { ...e, outcome: 'forged' } : e));
    const t1 = await verifyLedgerIntegrity({ events: mutated, anchors, rootVerifier: verifier });
    expect(t1.intact).toBe(false);
    expect(t1.firstViolation?.code).toBe('event_hash_mismatch');

    // Tamper 2: delete middle row (sequence gap).
    const gapped = events.filter((e) => e.seqNum !== 2);
    const t2 = await verifyLedgerIntegrity({ events: gapped, anchors, rootVerifier: verifier });
    expect(t2.intact).toBe(false);
    expect(t2.firstViolation?.code).toBe('sequence_gap_or_duplicate');

    // Tamper 3: forge anchor signature / rewrite anchor root.
    const badSigAnchor = [{ ...anchor, signature: Buffer.from('tampered').toString('base64url') }];
    const t3 = await verifyLedgerIntegrity({
      events,
      anchors: badSigAnchor,
      rootVerifier: verifier,
    });
    expect(t3.intact).toBe(false);
    expect(t3.firstViolation?.code).toBe('anchor_signature_invalid');

    // Tamper 4: DB anchor rewritten away from external WORM receipt even without verifier key.
    const fakeKeyPair = crypto.generateKeyPairSync('ed25519');
    const altVerifier = createLedgerRootVerifier({
      publicKeysByKeyId: {
        'ledger-k1': fakeKeyPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      },
    });
    const t4 = await verifyLedgerIntegrity({ events, anchors, rootVerifier: altVerifier });
    expect(t4.intact).toBe(false);
    expect(t4.firstViolation?.code).toBe('anchor_signature_invalid');

    // Tamper 5: missing external anchor receipt.
    const emptySink = createInMemoryWormAnchorSink();
    const t5 = await verifyLedgerIntegrity({
      events,
      anchors,
      rootVerifier: verifier,
      anchorSink: emptySink,
    });
    expect(t5.intact).toBe(false);
    expect(t5.firstViolation?.code).toBe('external_anchor_missing');
  });

  it('rejects malformed hashes, empty/odd Merkle inputs, and invalid signer/verifier parameters', () => {
    const edPair = crypto.generateKeyPairSync('ed25519');
    const privPem = edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pubPem = edPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const base = {
      id: '11111111-2222-4333-8444-555555555555',
      tenantId: TENANT_A,
      seqNum: 1,
      occurredAt: '2026-12-22T00:00:00.000Z',
      requestId: REQ_1,
      correlationId: 'corr-1',
      traceId: 'a'.repeat(32),
      eventType: 'request.completed',
      outcome: 'ok',
      actorType: 'api_key' as const,
      actorId: null,
      policyVersion: 'v1',
      detectorVersion: null,
      routerVersion: null,
      agentVersion: null,
      prevHash: GENESIS_PREV_HASH,
      signingKeyId: null,
    };

    expect(() => computeLedgerEventHash({ ...base, prevHash: 'NOT-HEX', metadata: {} })).toThrow(
      /prevHash must be a 64-char/,
    );

    // Arrays, Date instances, and undefined properties canonicalize identically across key orders.
    const when = new Date('2026-12-22T01:02:03.000Z');
    const hA = computeLedgerEventHash({
      ...base,
      metadata: { list: [when, { z: 1, a: 2 }], omitted: undefined },
    });
    const hB = computeLedgerEventHash({
      ...base,
      metadata: { list: [when.toISOString(), { a: 2, z: 1 }] },
    });
    expect(hA).toBe(hB);

    // Merkle edge cases: empty, invalid hex, exact domain-separated 1/2/3-leaf trees.
    const leafHash = (hex: string) =>
      crypto
        .createHash('sha256')
        .update(Buffer.from([0x00]))
        .update(Buffer.from(hex, 'hex'))
        .digest('hex');
    const nodeHash = (leftHex: string, rightHex: string) =>
      crypto
        .createHash('sha256')
        .update(Buffer.from([0x01]))
        .update(Buffer.from(leftHex, 'hex'))
        .update(Buffer.from(rightHex, 'hex'))
        .digest('hex');
    const aHex = 'a'.repeat(64);
    const bHex = 'b'.repeat(64);
    expect(() => computeMerkleRoot([])).toThrow(/empty event list/);
    expect(() => computeMerkleRoot(['xyz'])).toThrow(/64-char lowercase hex/);
    expect(computeMerkleRoot([hA])).toBe(leafHash(hA));
    expect(computeMerkleRoot([hA, aHex])).toBe(nodeHash(leafHash(hA), leafHash(aHex)));
    const r3 = computeMerkleRoot([hA, aHex, bHex]);
    const r4Dup = computeMerkleRoot([hA, aHex, bHex, bHex]);
    expect(r3).toBe(
      nodeHash(nodeHash(leafHash(hA), leafHash(aHex)), nodeHash(leafHash(bHex), leafHash(bHex))),
    );
    expect(r3).toBe(r4Dup);

    // Signer & verifier edge cases.
    expect(() => createLedgerRootSigner({ keyId: '   ', privateKeyPem: privPem })).toThrow(
      /keyId must be non-empty/,
    );
    const signer = createLedgerRootSigner({ keyId: 'k1', privateKeyPem: privPem });
    const payload = {
      tenantId: TENANT_A,
      fromSeq: 1,
      toSeq: 1,
      eventCount: 1,
      merkleRoot: r3,
      lastEventHash: hA,
      signingKeyId: 'k1',
    };
    expect(() => signer.sign({ ...payload, signingKeyId: 'wrong' })).toThrow(
      /does not match active signer/,
    );
    const sig = signer.sign(payload);
    const verifier = createLedgerRootVerifier({ publicKeysByKeyId: { k1: pubPem } });
    expect(verifier.hasKey('k1')).toBe(true);
    expect(verifier.hasKey('missing')).toBe(false);
    expect(verifier.verify(payload, sig)).toBe(true);
    expect(verifier.verify({ ...payload, signingKeyId: 'missing' }, sig)).toBe(false);
    expect(verifier.verify(payload, 'invalid-short-sig')).toBe(false);
  });
});
