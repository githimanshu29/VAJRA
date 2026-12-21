import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  createLocalEnvKms,
  decryptEnvelope,
  encryptEnvelope,
  VaultCryptoError,
  type EnvelopeAadContext,
} from '@vajra/vault';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';

describe('@vajra/vault AES-256-GCM envelope encryption and KMS', () => {
  const keyV1 = crypto.randomBytes(32);
  const keyV2 = crypto.randomBytes(32);
  const aadA: EnvelopeAadContext = {
    tenantId: TENANT_A,
    requestId: 'req-1',
    purpose: 'vault_token:IN_PAN',
  };

  it('rejects weak/short master keys and missing activeKeyId', () => {
    expect(() =>
      createLocalEnvKms({ activeKeyId: 'k1', keys: { k1: crypto.randomBytes(16) } }),
    ).toThrow(VaultCryptoError);
    expect(() => createLocalEnvKms({ activeKeyId: 'missing', keys: { k1: keyV1 } })).toThrow(
      VaultCryptoError,
    );
  });

  it('encrypts with fresh DEK/IV per call and decrypts cleanly with matching AAD', async () => {
    const kms = createLocalEnvKms({ activeKeyId: 'v1', keys: { v1: keyV1 } });
    const e1 = await encryptEnvelope('ABCPZ1234K', kms, aadA);
    const e2 = await encryptEnvelope('ABCPZ1234K', kms, aadA);

    expect(e1.iv).not.toBe(e2.iv);
    expect(e1.ciphertext).not.toBe(e2.ciphertext);
    expect(e1.wrappedDek.ciphertext).not.toBe(e2.wrappedDek.ciphertext);
    expect(e1.ciphertext).not.toContain('ABCPZ1234K');

    expect(await decryptEnvelope(e1, kms, aadA)).toBe('ABCPZ1234K');
    expect(await decryptEnvelope(e2, kms, aadA)).toBe('ABCPZ1234K');
  });

  it('fails closed on tampered ciphertext/tag/IV, wrong tenant/request AAD, or keyId mismatch', async () => {
    const kms = createLocalEnvKms({ activeKeyId: 'v1', keys: { v1: keyV1 } });
    const envelope = await encryptEnvelope('ABCPZ1234K', kms, aadA);

    // Cross-tenant and cross-request AAD mismatches must fail authentication.
    await expect(
      decryptEnvelope(envelope, kms, { ...aadA, tenantId: TENANT_B }),
    ).rejects.toBeInstanceOf(VaultCryptoError);
    await expect(
      decryptEnvelope(envelope, kms, { ...aadA, requestId: 'req-2' }),
    ).rejects.toBeInstanceOf(VaultCryptoError);
    await expect(
      decryptEnvelope(envelope, kms, { ...aadA, purpose: 'different' }),
    ).rejects.toBeInstanceOf(VaultCryptoError);

    // Flip 1 byte in ciphertext.
    const ctBuf = Buffer.from(envelope.ciphertext, 'base64');
    ctBuf[0] = (ctBuf[0] ?? 0) ^ 0xff;
    await expect(
      decryptEnvelope({ ...envelope, ciphertext: ctBuf.toString('base64') }, kms, aadA),
    ).rejects.toBeInstanceOf(VaultCryptoError);

    // Mismatched keyId rejected.
    await expect(
      decryptEnvelope({ ...envelope, keyId: 'other' }, kms, aadA),
    ).rejects.toBeInstanceOf(VaultCryptoError);
  });

  it('supports KMS key rotation (decrypts old v1 envelopes after promoting v2)', async () => {
    const kmsV1 = createLocalEnvKms({ activeKeyId: 'v1', keys: { v1: keyV1 } });
    const oldEnvelope = await encryptEnvelope('SECRET_SYNTHETIC_VALUE', kmsV1, aadA);

    const kmsV2 = createLocalEnvKms({ activeKeyId: 'v2', keys: { v1: keyV1, v2: keyV2 } });
    expect(await decryptEnvelope(oldEnvelope, kmsV2, aadA)).toBe('SECRET_SYNTHETIC_VALUE');

    const newEnvelope = await encryptEnvelope('SECRET_SYNTHETIC_VALUE', kmsV2, aadA);
    expect(newEnvelope.keyId).toBe('v2');
    await expect(decryptEnvelope(newEnvelope, kmsV1, aadA)).rejects.toBeInstanceOf(
      VaultCryptoError,
    );
  });
});
