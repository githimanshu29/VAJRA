import crypto from 'node:crypto';
import { z } from 'zod';

const AES_GCM_ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH_BYTES = 32;
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;

export const envelopeAadContextSchema = z.strictObject({
  tenantId: z.uuid(),
  requestId: z.string().min(1).max(128),
  purpose: z.string().min(1).max(128),
});
export type EnvelopeAadContext = z.infer<typeof envelopeAadContextSchema>;

export const wrappedDataKeySchema = z.strictObject({
  keyId: z.string().min(1).max(128),
  iv: z.string().min(1),
  authTag: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type WrappedDataKey = z.infer<typeof wrappedDataKeySchema>;

export const encryptedEnvelopeSchema = z.strictObject({
  version: z.literal(1),
  algorithm: z.literal(AES_GCM_ALGORITHM),
  keyId: z.string().min(1).max(128),
  iv: z.string().min(1),
  authTag: z.string().min(1),
  // Empty plaintext produces a valid 0-byte AES-GCM ciphertext.
  ciphertext: z.string(),
  wrappedDek: wrappedDataKeySchema,
});
export type EncryptedEnvelope = z.infer<typeof encryptedEnvelopeSchema>;

export interface KeyManagementService {
  readonly activeKeyId: string;
  wrapDataKey(plainDek: Buffer, aadContext: EnvelopeAadContext): Promise<WrappedDataKey>;
  unwrapDataKey(wrapped: WrappedDataKey, aadContext: EnvelopeAadContext): Promise<Buffer>;
}

export class VaultCryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultCryptoError';
  }
}

function serializeAad(context: EnvelopeAadContext, layer: 'dek' | 'payload'): Buffer {
  const valid = envelopeAadContextSchema.safeParse(context);
  if (!valid.success) {
    throw new VaultCryptoError('Invalid AAD context for envelope encryption.');
  }
  return Buffer.from(
    JSON.stringify({
      layer,
      tenantId: valid.data.tenantId,
      requestId: valid.data.requestId,
      purpose: valid.data.purpose,
    }),
    'utf8',
  );
}

function encryptAesGcm(key: Buffer, plaintext: Buffer, aad: Buffer) {
  if (key.length !== KEY_LENGTH_BYTES) {
    throw new VaultCryptoError('Encryption key must be exactly 32 bytes (256 bits).');
  }
  const iv = crypto.randomBytes(IV_LENGTH_BYTES);
  const cipher = crypto.createCipheriv(AES_GCM_ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH_BYTES,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

function decryptAesGcm(
  key: Buffer,
  ivB64: string,
  authTagB64: string,
  ciphertextB64: string,
  aad: Buffer,
): Buffer {
  if (key.length !== KEY_LENGTH_BYTES) {
    throw new VaultCryptoError('Decryption key must be exactly 32 bytes (256 bits).');
  }
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(authTagB64, 'base64');
  const ciphertext = Buffer.from(ciphertextB64, 'base64');

  if (iv.length !== IV_LENGTH_BYTES || authTag.length !== AUTH_TAG_LENGTH_BYTES) {
    throw new VaultCryptoError('Invalid IV or authentication tag length.');
  }

  try {
    const decipher = crypto.createDecipheriv(AES_GCM_ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH_BYTES,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new VaultCryptoError('Envelope authentication or decryption failed.');
  }
}

export interface LocalEnvKmsOptions {
  readonly activeKeyId: string;
  /** Map of keyId -> exact 32-byte master key (supports seamless key rotation). */
  readonly keys: Readonly<Record<string, Buffer>>;
}

/**
 * Local development / test KMS implementation using node:crypto AES-256-GCM.
 * Never hard-codes a key; fails closed if activeKeyId is missing or any key != 32 bytes.
 * Production deployments should supply a managed KMS adapter implementing KeyManagementService.
 */
export function createLocalEnvKms(options: LocalEnvKmsOptions): KeyManagementService {
  const keyRing = new Map<string, Buffer>();
  for (const [keyId, keyBuf] of Object.entries(options.keys)) {
    if (keyId.trim().length === 0) {
      throw new VaultCryptoError('KMS keyId must be a non-empty string.');
    }
    if (keyBuf.length !== KEY_LENGTH_BYTES) {
      throw new VaultCryptoError(`KMS key "${keyId}" must be exactly 32 bytes.`);
    }
    keyRing.set(keyId, Buffer.from(keyBuf));
  }

  if (!keyRing.has(options.activeKeyId)) {
    throw new VaultCryptoError(
      `Active KMS key "${options.activeKeyId}" is not present in keyring.`,
    );
  }

  return {
    activeKeyId: options.activeKeyId,

    wrapDataKey(plainDek: Buffer, aadContext: EnvelopeAadContext): Promise<WrappedDataKey> {
      const masterKey = keyRing.get(options.activeKeyId);
      if (masterKey === undefined) {
        return Promise.reject(new VaultCryptoError('Active master key unavailable.'));
      }
      if (plainDek.length !== KEY_LENGTH_BYTES) {
        return Promise.reject(new VaultCryptoError('Data encryption key must be 32 bytes.'));
      }
      const aad = serializeAad(aadContext, 'dek');
      const encrypted = encryptAesGcm(masterKey, plainDek, aad);
      return Promise.resolve({
        keyId: options.activeKeyId,
        ...encrypted,
      });
    },

    unwrapDataKey(wrapped: WrappedDataKey, aadContext: EnvelopeAadContext): Promise<Buffer> {
      const parsed = wrappedDataKeySchema.safeParse(wrapped);
      if (!parsed.success) {
        return Promise.reject(new VaultCryptoError('Invalid wrapped data key format.'));
      }
      const masterKey = keyRing.get(parsed.data.keyId);
      if (masterKey === undefined) {
        return Promise.reject(new VaultCryptoError('Referenced KMS key is unavailable.'));
      }
      const aad = serializeAad(aadContext, 'dek');
      return Promise.resolve(
        decryptAesGcm(masterKey, parsed.data.iv, parsed.data.authTag, parsed.data.ciphertext, aad),
      );
    },
  };
}

export async function encryptEnvelope(
  plaintext: string,
  kms: KeyManagementService,
  aadContext: EnvelopeAadContext,
): Promise<EncryptedEnvelope> {
  const dek = crypto.randomBytes(KEY_LENGTH_BYTES);
  const plaintextBuf = Buffer.from(plaintext, 'utf8');
  try {
    const payloadAad = serializeAad(aadContext, 'payload');
    const encryptedPayload = encryptAesGcm(dek, plaintextBuf, payloadAad);
    const wrappedDek = await kms.wrapDataKey(dek, aadContext);

    return {
      version: 1,
      algorithm: AES_GCM_ALGORITHM,
      keyId: wrappedDek.keyId,
      iv: encryptedPayload.iv,
      authTag: encryptedPayload.authTag,
      ciphertext: encryptedPayload.ciphertext,
      wrappedDek,
    };
  } finally {
    // Best-effort zeroization of transient key and plaintext buffers.
    dek.fill(0);
    plaintextBuf.fill(0);
  }
}

export async function decryptEnvelope(
  envelope: EncryptedEnvelope,
  kms: KeyManagementService,
  aadContext: EnvelopeAadContext,
): Promise<string> {
  const parsed = encryptedEnvelopeSchema.safeParse(envelope);
  if (!parsed.success) {
    throw new VaultCryptoError('Invalid encrypted envelope shape.');
  }
  if (parsed.data.keyId !== parsed.data.wrappedDek.keyId) {
    throw new VaultCryptoError('Envelope keyId mismatch.');
  }

  const dek = await kms.unwrapDataKey(parsed.data.wrappedDek, aadContext);
  let plaintextBuf: Buffer | undefined;
  try {
    const payloadAad = serializeAad(aadContext, 'payload');
    plaintextBuf = decryptAesGcm(
      dek,
      parsed.data.iv,
      parsed.data.authTag,
      parsed.data.ciphertext,
      payloadAad,
    );
    return plaintextBuf.toString('utf8');
  } finally {
    dek.fill(0);
    plaintextBuf?.fill(0);
  }
}
