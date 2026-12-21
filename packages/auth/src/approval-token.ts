import crypto from 'node:crypto';
import { approvalTokenClaimsSchema, type ApprovalTokenClaims } from '@vajra/shared-types';
import { z } from 'zod';

const approvalTokenHeaderSchema = z.strictObject({
  alg: z.literal('EdDSA'),
  typ: z.literal('VAJRA-APPROVAL+JWS'),
  kid: z.string().min(1).max(64),
});

export interface ApprovalTokenSigner {
  readonly activeKeyId: string;
  sign(claims: ApprovalTokenClaims): string;
}

export type ApprovalTokenVerifyResult =
  | { readonly ok: true; readonly claims: ApprovalTokenClaims; readonly kid: string }
  | {
      readonly ok: false;
      readonly reason: 'invalid_format' | 'unknown_key' | 'invalid_signature' | 'expired';
    };

export interface ApprovalTokenVerifier {
  verify(rawToken: string, now?: Date): ApprovalTokenVerifyResult;
}

export function generateApprovalNonce(): string {
  // 192 bits of CSPRNG entropy encoded base64url (32 chars).
  return crypto.randomBytes(24).toString('base64url');
}

export function hashApprovalNonce(nonce: string): string {
  return crypto.createHash('sha256').update(nonce, 'utf8').digest('hex');
}

function decodeBase64UrlJson(segment: string): unknown {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error('Invalid base64url segment.');
  }
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

/**
 * Ed25519 approval-token signer (dedicated key domain, separate from API-key hashes,
 * Vault KMS keys, and PRINCIPAL_REF_SECRET).
 */
export function createApprovalTokenSigner(options: {
  readonly activeKeyId: string;
  readonly privateKeyPem: string;
}): ApprovalTokenSigner {
  if (options.activeKeyId.length === 0) {
    throw new Error('activeKeyId must not be empty.');
  }
  const privateKey = crypto.createPrivateKey(options.privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Approval signing key must be Ed25519.');
  }

  return {
    activeKeyId: options.activeKeyId,
    sign(claims: ApprovalTokenClaims): string {
      const validated = approvalTokenClaimsSchema.parse(claims);
      const headerSegment = Buffer.from(
        JSON.stringify({ alg: 'EdDSA', typ: 'VAJRA-APPROVAL+JWS', kid: options.activeKeyId }),
        'utf8',
      ).toString('base64url');
      const payloadSegment = Buffer.from(JSON.stringify(validated), 'utf8').toString('base64url');
      const signingInput = `${headerSegment}.${payloadSegment}`;
      const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKey);
      return `${signingInput}.${signature.toString('base64url')}`;
    },
  };
}

/**
 * Ed25519 approval-token verifier (public keys only — supports `kid` rotation without
 * distributing signing keys to gateway verifier instances).
 */
export function createApprovalTokenVerifier(options: {
  readonly publicKeysByKid: Readonly<Record<string, string>>;
}): ApprovalTokenVerifier {
  const keyObjects = new Map<string, crypto.KeyObject>();
  for (const [kid, pem] of Object.entries(options.publicKeysByKid)) {
    const key = crypto.createPublicKey(pem);
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error(`Approval public key ${kid} must be Ed25519.`);
    }
    keyObjects.set(kid, key);
  }

  return {
    verify(rawToken: string, now = new Date()): ApprovalTokenVerifyResult {
      const parts = rawToken.split('.');
      if (parts.length !== 3) {
        return { ok: false, reason: 'invalid_format' };
      }
      const [headerSeg, payloadSeg, sigSeg] = parts;
      if (
        headerSeg === undefined ||
        payloadSeg === undefined ||
        sigSeg === undefined ||
        !/^[A-Za-z0-9_-]+$/.test(sigSeg)
      ) {
        return { ok: false, reason: 'invalid_format' };
      }

      let rawHeader: unknown;
      let rawPayload: unknown;
      try {
        rawHeader = decodeBase64UrlJson(headerSeg);
        rawPayload = decodeBase64UrlJson(payloadSeg);
      } catch {
        return { ok: false, reason: 'invalid_format' };
      }

      const parsedHeader = approvalTokenHeaderSchema.safeParse(rawHeader);
      if (!parsedHeader.success) {
        return { ok: false, reason: 'invalid_format' };
      }

      const publicKey = keyObjects.get(parsedHeader.data.kid);
      if (publicKey === undefined) {
        return { ok: false, reason: 'unknown_key' };
      }

      const signingInput = Buffer.from(`${headerSeg}.${payloadSeg}`, 'utf8');
      const sigBytes = Buffer.from(sigSeg, 'base64url');
      let validSig: boolean;
      try {
        validSig = crypto.verify(null, signingInput, publicKey, sigBytes);
      } catch {
        return { ok: false, reason: 'invalid_signature' };
      }
      if (!validSig) {
        return { ok: false, reason: 'invalid_signature' };
      }

      const parsedClaims = approvalTokenClaimsSchema.safeParse(rawPayload);
      if (!parsedClaims.success) {
        return { ok: false, reason: 'invalid_format' };
      }

      const expiresAtMs = Date.parse(parsedClaims.data.expiresAt);
      if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now.getTime()) {
        return { ok: false, reason: 'expired' };
      }

      return { ok: true, claims: parsedClaims.data, kid: parsedHeader.data.kid };
    },
  };
}
