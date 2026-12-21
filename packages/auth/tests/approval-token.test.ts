import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  createApprovalTokenSigner,
  createApprovalTokenVerifier,
  generateApprovalNonce,
  hashApprovalNonce,
} from '@vajra/auth';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const APP_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';
const DEC_A = 'aaaa4444-4444-4444-8444-444444444444';
const APPROVAL_ID = 'aaaa5555-5555-4555-8555-555555555555';
const APPROVER_ID = 'aaaa6666-6666-4666-8666-666666666666';

function generateEd25519Pair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

describe('@vajra/auth Ed25519 approval tokens (ADR-0006)', () => {
  it('signs and verifies compact EdDSA tokens with kid rotation, rejecting tamper, alg confusion, and expiry', () => {
    const key1 = generateEd25519Pair();
    const key2 = generateEd25519Pair();
    const now = new Date('2026-12-21T12:00:00.000Z');
    const expiresAt = new Date(now.getTime() + 15 * 60_000);
    const nonce = generateApprovalNonce();

    const signer = createApprovalTokenSigner({
      activeKeyId: 'k1',
      privateKeyPem: key1.privateKeyPem,
    });
    const verifier = createApprovalTokenVerifier({
      publicKeysByKid: {
        k1: key1.publicKeyPem,
        k2: key2.publicKeyPem,
      },
    });

    const token = signer.sign({
      approvalId: APPROVAL_ID,
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestId: REQ_A,
      decisionId: DEC_A,
      payloadDigest: 'a'.repeat(64),
      digestVersion: 'sha256-canon-v1',
      policyVersion: 'phase2-deterministic-v0.2.0',
      decisionVersion: 1,
      approvedRuleIds: ['VAJRA-P2-OBFUSCATION-001'],
      approverId: APPROVER_ID,
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      nonce,
    });

    const ok = verifier.verify(token, now);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.claims.approvalId).toBe(APPROVAL_ID);
      expect(ok.claims.nonce).toBe(nonce);
      expect(hashApprovalNonce(ok.claims.nonce)).toMatch(/^[a-f0-9]{64}$/);
    }

    // Expired at exact boundary (expiresAt <= now).
    expect(verifier.verify(token, expiresAt)).toEqual({ ok: false, reason: 'expired' });

    // Unknown kid rejected.
    const unknownKeySigner = createApprovalTokenSigner({
      activeKeyId: 'unknown',
      privateKeyPem: key2.privateKeyPem,
    });
    const unknownToken = unknownKeySigner.sign({
      approvalId: APPROVAL_ID,
      tenantId: TENANT_A,
      applicationId: APP_A,
      requestId: REQ_A,
      decisionId: DEC_A,
      payloadDigest: 'a'.repeat(64),
      digestVersion: 'sha256-canon-v1',
      policyVersion: 'phase2-deterministic-v0.2.0',
      decisionVersion: 1,
      approvedRuleIds: ['VAJRA-P2-OBFUSCATION-001'],
      approverId: APPROVER_ID,
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      nonce,
    });
    expect(verifier.verify(unknownToken, now)).toEqual({ ok: false, reason: 'unknown_key' });

    // Tampered payload rejected.
    const parts = token.split('.');
    const headerSeg = parts[0] ?? '';
    const payloadSeg = parts[1] ?? '';
    const sigSeg = parts[2] ?? '';
    const tamperedPayload = Buffer.from(
      JSON.stringify({
        ...(JSON.parse(Buffer.from(payloadSeg, 'base64url').toString('utf8')) as object),
        tenantId: '22222222-2222-4222-8222-222222222222',
      }),
      'utf8',
    ).toString('base64url');
    expect(verifier.verify(`${headerSeg}.${tamperedPayload}.${sigSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_signature',
    });

    // Alg confusion ("none") rejected.
    const noneHeader = Buffer.from(
      JSON.stringify({ alg: 'none', typ: 'VAJRA-APPROVAL+JWS', kid: 'k1' }),
    ).toString('base64url');
    expect(verifier.verify(`${noneHeader}.${payloadSeg}.${sigSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });

    // Wrong segment count, invalid base64url chars, and corrupt JSON rejected.
    expect(verifier.verify(`${headerSeg}.${payloadSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    expect(verifier.verify(`${headerSeg}.${payloadSeg}.${sigSeg}.extra`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    expect(verifier.verify(`${headerSeg}.${payloadSeg}.bad!sig`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    expect(verifier.verify(`bad!hdr.${payloadSeg}.${sigSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    const badJsonSeg = Buffer.from('{not-json', 'utf8').toString('base64url');
    expect(verifier.verify(`${badJsonSeg}.${payloadSeg}.${sigSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    expect(verifier.verify(`${headerSeg}.${badJsonSeg}.${sigSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    // Exact typ + kid mismatch rejected.
    const wrongTypHeader = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'k1' }),
    ).toString('base64url');
    expect(verifier.verify(`${wrongTypHeader}.${payloadSeg}.${sigSeg}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });

    // Exact SHA-256 hex digest check on nonce hashing and valid-signature invalid-claims rejection.
    expect(hashApprovalNonce(nonce)).toBe(
      crypto.createHash('sha256').update(nonce, 'utf8').digest('hex'),
    );
    const badClaimsPayload = Buffer.from(JSON.stringify({ approvalId: 'not-a-uuid' })).toString(
      'base64url',
    );
    const badClaimsInput = `${headerSeg}.${badClaimsPayload}`;
    const badClaimsSig = crypto
      .sign(null, Buffer.from(badClaimsInput, 'utf8'), crypto.createPrivateKey(key1.privateKeyPem))
      .toString('base64url');
    expect(verifier.verify(`${badClaimsInput}.${badClaimsSig}`, now)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
    // Truncated signature rejected as invalid_signature.
    expect(verifier.verify(`${headerSeg}.${payloadSeg}.AAAA`, now)).toEqual({
      ok: false,
      reason: 'invalid_signature',
    });
  });

  it('rejects empty activeKeyId and non-Ed25519 keys on signer and verifier construction', () => {
    const edPair = generateEd25519Pair();
    const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ecPriv = ecPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const ecPub = ecPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    expect(() =>
      createApprovalTokenSigner({ activeKeyId: '', privateKeyPem: edPair.privateKeyPem }),
    ).toThrow('activeKeyId must not be empty.');
    expect(() => createApprovalTokenSigner({ activeKeyId: 'k1', privateKeyPem: ecPriv })).toThrow(
      'Approval signing key must be Ed25519.',
    );
    expect(() => createApprovalTokenVerifier({ publicKeysByKid: { k1: ecPub } })).toThrow(
      'Approval public key k1 must be Ed25519.',
    );
  });
});
