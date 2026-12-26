import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { resolveApprovalKeyConfig } from '@vajra/api';
import { generateApprovalNonce } from '@vajra/auth';

function generateEd25519Pair() {
  const pair = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

function makeSampleClaims() {
  const now = new Date();
  return {
    approvalId: '11111111-1111-4111-8111-111111111111',
    tenantId: '22222222-2222-4222-8222-222222222222',
    applicationId: '33333333-3333-4333-8333-333333333333',
    requestId: '44444444-4444-4444-8444-444444444444',
    decisionId: '55555555-5555-4555-8555-555555555555',
    payloadDigest: 'a'.repeat(64),
    digestVersion: 'sha256-canon-v1' as const,
    policyVersion: 'phase2-v1',
    decisionVersion: 1,
    approvedRuleIds: ['VAJRA-P2-ESCALATE-OBF-001'],
    approverId: '66666666-6666-4666-8666-666666666666',
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 60_000).toISOString(),
    nonce: generateApprovalNonce(),
  };
}

describe('resolveApprovalKeyConfig', () => {
  it('returns empty config when no approval env vars are provided', () => {
    const resolved = resolveApprovalKeyConfig({});
    expect(resolved.signer).toBeUndefined();
    expect(resolved.verifier).toBeUndefined();
  });

  it('fails closed when only APPROVAL_SIGNING_KEY_ID or APPROVAL_PRIVATE_KEY_PEM is set', () => {
    const { privateKeyPem } = generateEd25519Pair();
    expect(() => resolveApprovalKeyConfig({ APPROVAL_SIGNING_KEY_ID: 'k1' })).toThrow(
      /must both be set/i,
    );
    expect(() => resolveApprovalKeyConfig({ APPROVAL_PRIVATE_KEY_PEM: privateKeyPem })).toThrow(
      /must both be set/i,
    );
  });

  it('supports escaped \\n PEMs and auto-derives the verifier public key when JSON keyring is omitted', () => {
    const { privateKeyPem } = generateEd25519Pair();
    const escaped = privateKeyPem.replace(/\n/g, '\\n');
    const resolved = resolveApprovalKeyConfig({
      APPROVAL_SIGNING_KEY_ID: 'dev-k1',
      APPROVAL_PRIVATE_KEY_PEM: escaped,
    });
    expect(resolved.signer).toBeDefined();
    expect(resolved.verifier).toBeDefined();

    const token = resolved.signer?.sign(makeSampleClaims()) ?? '';
    const verified = resolved.verifier?.verify(token);
    expect(verified?.ok).toBe(true);
  });

  it('uses APPROVAL_PUBLIC_KEYS_JSON strictly for verifier-only mode and rejects unknown kids', () => {
    const pairA = generateEd25519Pair();
    const pairB = generateEd25519Pair();

    const verifierOnly = resolveApprovalKeyConfig({
      APPROVAL_PUBLIC_KEYS_JSON: JSON.stringify({ k1: pairA.publicKeyPem }),
    });
    expect(verifierOnly.signer).toBeUndefined();
    expect(verifierOnly.verifier).toBeDefined();

    const signerB = resolveApprovalKeyConfig({
      APPROVAL_SIGNING_KEY_ID: 'k2',
      APPROVAL_PRIVATE_KEY_PEM: pairB.privateKeyPem,
    }).signer;
    const tokenFromUnknownKey = signerB?.sign(makeSampleClaims()) ?? '';
    expect(verifierOnly.verifier?.verify(tokenFromUnknownKey)).toEqual({
      ok: false,
      reason: 'unknown_key',
    });
  });

  it('rejects malformed or empty APPROVAL_PUBLIC_KEYS_JSON without echoing secret values', () => {
    const canary = 'BAD_APPROVAL_KEYRING_CANARY';
    let caught: unknown;
    try {
      resolveApprovalKeyConfig({ APPROVAL_PUBLIC_KEYS_JSON: canary });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).not.toContain(canary);
    expect(() => resolveApprovalKeyConfig({ APPROVAL_PUBLIC_KEYS_JSON: '{}' })).toThrow(
      /non-empty JSON object/i,
    );
  });

  it('rejects non-Ed25519 keys fail-closed', () => {
    const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPrivatePem = ecPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    expect(() =>
      resolveApprovalKeyConfig({
        APPROVAL_SIGNING_KEY_ID: 'ec-k1',
        APPROVAL_PRIVATE_KEY_PEM: ecPrivatePem,
      }),
    ).toThrow(/Ed25519/i);
  });
});

it('rejects a missing or mismatched active verifier during rotation and accepts overlapping keyrings', () => {
  const old = generateEd25519Pair(),
    active = generateEd25519Pair();
  const configure = (ring: Record<string, string>) =>
    resolveApprovalKeyConfig({
      APPROVAL_SIGNING_KEY_ID: 'new',
      APPROVAL_PRIVATE_KEY_PEM: active.privateKeyPem,
      APPROVAL_PUBLIC_KEYS_JSON: JSON.stringify(ring),
    });
  expect(() => configure({ old: old.publicKeyPem })).toThrow(/match/);
  expect(() => configure({ new: old.publicKeyPem })).toThrow(/match/);
  const { signer, verifier } = configure({ old: old.publicKeyPem, new: active.publicKeyPem });
  expect(verifier?.verify(signer?.sign(makeSampleClaims()) ?? '').ok).toBe(true);
});
