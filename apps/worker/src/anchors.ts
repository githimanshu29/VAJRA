import { ledgerStorage, type AppEnv } from '@vajra/config';
import {
  createLedgerRootSigner,
  createLocalFileWormAnchorSink,
  createS3AnchorSink,
  assertProductionAnchorSink,
} from '@vajra/ledger';
import { createPublicKey } from 'node:crypto';
import { z } from 'zod';

// Resolve before connecting a queue consumer. Partial configuration cannot silently disable anchoring.
export async function resolveWorkerAnchors(env: AppEnv, tenantIds: readonly string[]) {
  const storage = ledgerStorage(env);
  const deployed =
    env.NODE_ENV === 'production' || env.VAJRA_ENV === 'staging' || env.VAJRA_ENV === 'production';
  const {
    WORKER_ANCHOR_DIR: directory,
    WORKER_LEDGER_SIGNING_KEY_ID: keyId,
    WORKER_LEDGER_PRIVATE_KEY_PEM: key,
  } = env;
  if (deployed && (!storage || !tenantIds.length || !env.WORKER_DATABASE_URL))
    throw new Error(
      'Staging and production workers require S3 storage, tenant IDs and WORKER_DATABASE_URL.',
    );
  if (!storage && !directory && !keyId && !key) return undefined;
  if (!tenantIds.length || !keyId || !key || Boolean(storage) === Boolean(directory))
    throw new Error(
      'Configure worker tenant IDs, both signing settings and exactly one anchor destination.',
    );
  const privateKeyPem = key.replace(/\\n/g, '\n');
  const signer = createLedgerRootSigner({ keyId, privateKeyPem });
  if (deployed || env.LEDGER_PUBLIC_KEYS_JSON) {
    const keys = z
      .record(z.string(), z.string())
      .parse(JSON.parse(env.LEDGER_PUBLIC_KEYS_JSON ?? '{}'));
    const active = keys[keyId];
    if (!active || !createPublicKey(active).equals(createPublicKey(privateKeyPem)))
      throw new Error('Worker signing key must match its LEDGER_PUBLIC_KEYS_JSON entry.');
  }
  const sink = storage
    ? await createS3AnchorSink(storage)
    : createLocalFileWormAnchorSink({ directory: directory ?? '' });
  assertProductionAnchorSink(sink, deployed ? 'production' : env.VAJRA_ENV);
  return { signer, sink };
}
