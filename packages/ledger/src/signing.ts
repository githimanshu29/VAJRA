import crypto from 'node:crypto';
import { canonicalJson } from './hash-chain.js';

export const ANCHOR_SIGNATURE_VERSION = 'vajra-anchor-ed25519-v1';

export interface LedgerAnchorSigningPayload {
  readonly tenantId: string;
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly eventCount: number;
  readonly merkleRoot: string;
  readonly lastEventHash: string;
  readonly signingKeyId: string;
}

export interface LedgerRootSigner {
  readonly keyId: string;
  sign(payload: LedgerAnchorSigningPayload): string;
}

export interface LedgerRootVerifier {
  hasKey(keyId: string): boolean;
  verify(payload: LedgerAnchorSigningPayload, signatureBase64Url: string): boolean;
}

function serializeAnchorPayload(payload: LedgerAnchorSigningPayload): Buffer {
  return Buffer.from(
    canonicalJson({
      version: ANCHOR_SIGNATURE_VERSION,
      tenantId: payload.tenantId,
      fromSeq: payload.fromSeq,
      toSeq: payload.toSeq,
      eventCount: payload.eventCount,
      merkleRoot: payload.merkleRoot,
      lastEventHash: payload.lastEventHash,
      signingKeyId: payload.signingKeyId,
    }),
    'utf8',
  );
}

/**
 * Ed25519 root signer intended to hold private keys strictly OUTSIDE PostgreSQL
 * (external KMS/HSM/secret store). Only public keys are needed for verification.
 */
export function createLedgerRootSigner(options: {
  readonly keyId: string;
  readonly privateKeyPem: string;
}): LedgerRootSigner {
  if (options.keyId.trim().length === 0) {
    throw new Error('Ledger signing keyId must be non-empty.');
  }
  const keyObject = crypto.createPrivateKey(options.privateKeyPem);
  if (keyObject.asymmetricKeyType !== 'ed25519')
    throw new Error('Ledger signing requires Ed25519.');
  return {
    keyId: options.keyId,
    sign(payload: LedgerAnchorSigningPayload): string {
      if (payload.signingKeyId !== options.keyId) {
        throw new Error('Anchor signing payload keyId does not match active signer.');
      }
      const sig = crypto.sign(null, serializeAnchorPayload(payload), keyObject);
      return sig.toString('base64url');
    },
  };
}

export function createLedgerRootVerifier(options: {
  readonly publicKeysByKeyId: Readonly<Record<string, string>>;
}): LedgerRootVerifier {
  const keys = new Map<string, crypto.KeyObject>();
  for (const [keyId, pem] of Object.entries(options.publicKeysByKeyId)) {
    const key = crypto.createPublicKey(pem);
    if (key.asymmetricKeyType !== 'ed25519')
      throw new Error('Ledger verification requires Ed25519.');
    keys.set(keyId, key);
  }
  if (!keys.size) throw new Error('Ledger verification requires a nonempty keyring.');
  return {
    hasKey(keyId: string): boolean {
      return keys.has(keyId);
    },
    verify(payload: LedgerAnchorSigningPayload, signatureBase64Url: string): boolean {
      const pubKey = keys.get(payload.signingKeyId);
      if (pubKey === undefined) {
        return false;
      }
      try {
        const sigBuf = Buffer.from(signatureBase64Url, 'base64url');
        return crypto.verify(null, serializeAnchorPayload(payload), pubKey, sigBuf);
      } catch {
        return false;
      }
    },
  };
}
