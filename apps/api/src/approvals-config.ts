import crypto from 'node:crypto';
import {
  createApprovalTokenSigner,
  createApprovalTokenVerifier,
  type ApprovalTokenSigner,
  type ApprovalTokenVerifier,
} from '@vajra/auth';
import type { AppEnv } from '@vajra/config';
import { z } from 'zod';

const publicKeyMapSchema = z.record(z.string().min(1).max(64), z.string().min(1));

export interface ResolvedApprovalKeyConfig {
  readonly signer?: ApprovalTokenSigner | undefined;
  readonly verifier?: ApprovalTokenVerifier | undefined;
}

function normalizePem(raw: string): string {
  return raw.replace(/\\n/g, '\n').trim();
}

/**
 * Resolves optional ADR-0006 Ed25519 approval signing/verification keys from env.
 * - Fails closed if signing key ID and private key PEM are only partially set.
 * - Uses `APPROVAL_PUBLIC_KEYS_JSON` strictly as the verifier keyring when supplied
 *   (supports key rotation and verifier-only gateways without private keys).
 * - Derives the single active public key from `APPROVAL_PRIVATE_KEY_PEM` only when
 *   `APPROVAL_PUBLIC_KEYS_JSON` is omitted (single-node local dev convenience).
 */
export function resolveApprovalKeyConfig(
  env: Pick<
    AppEnv,
    'APPROVAL_SIGNING_KEY_ID' | 'APPROVAL_PRIVATE_KEY_PEM' | 'APPROVAL_PUBLIC_KEYS_JSON'
  >,
): ResolvedApprovalKeyConfig {
  const hasKeyId = env.APPROVAL_SIGNING_KEY_ID !== undefined;
  const hasPrivatePem = env.APPROVAL_PRIVATE_KEY_PEM !== undefined;

  if (hasKeyId !== hasPrivatePem) {
    throw new Error(
      'APPROVAL_SIGNING_KEY_ID and APPROVAL_PRIVATE_KEY_PEM must both be set when configuring approval signing.',
    );
  }

  let signer: ApprovalTokenSigner | undefined;
  let derivedPublicKeyEntry: { readonly kid: string; readonly pem: string } | undefined;

  if (env.APPROVAL_SIGNING_KEY_ID !== undefined && env.APPROVAL_PRIVATE_KEY_PEM !== undefined) {
    const privateKeyPem = normalizePem(env.APPROVAL_PRIVATE_KEY_PEM);
    signer = createApprovalTokenSigner({
      activeKeyId: env.APPROVAL_SIGNING_KEY_ID,
      privateKeyPem,
    });
    const publicKeyObj = crypto.createPublicKey(privateKeyPem);
    derivedPublicKeyEntry = {
      kid: env.APPROVAL_SIGNING_KEY_ID,
      pem: publicKeyObj.export({ type: 'spki', format: 'pem' }).toString(),
    };
  }

  let verifier: ApprovalTokenVerifier | undefined;
  if (env.APPROVAL_PUBLIC_KEYS_JSON !== undefined) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(env.APPROVAL_PUBLIC_KEYS_JSON);
    } catch {
      throw new Error('APPROVAL_PUBLIC_KEYS_JSON must be valid JSON.');
    }
    const validated = publicKeyMapSchema.safeParse(parsedJson);
    if (!validated.success || Object.keys(validated.data).length === 0) {
      throw new Error(
        'APPROVAL_PUBLIC_KEYS_JSON must be a non-empty JSON object mapping key IDs to Ed25519 SPKI PEM strings.',
      );
    }
    const normalizedMap = Object.fromEntries(
      Object.entries(validated.data).map(([kid, pem]) => [kid, normalizePem(pem)]),
    );
    if (derivedPublicKeyEntry) {
      const configured = normalizedMap[derivedPublicKeyEntry.kid];
      if (
        !configured ||
        !crypto
          .createPublicKey(configured)
          .equals(crypto.createPublicKey(derivedPublicKeyEntry.pem))
      )
        throw new Error('Active approval signing key must match its verifier keyring entry.');
    }
    verifier = createApprovalTokenVerifier({ publicKeysByKid: normalizedMap });
  } else if (derivedPublicKeyEntry !== undefined) {
    verifier = createApprovalTokenVerifier({
      publicKeysByKid: { [derivedPublicKeyEntry.kid]: derivedPublicKeyEntry.pem },
    });
  }

  return {
    ...(signer !== undefined ? { signer } : {}),
    ...(verifier !== undefined ? { verifier } : {}),
  };
}
