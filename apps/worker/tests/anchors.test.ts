import { it, expect } from 'vitest';
import { loadEnv } from '@vajra/config';
import { resolveWorkerAnchors } from '../src/anchors.js';
it('does not silently disable production anchoring or start consumers with partial configuration', async () => {
  await expect(resolveWorkerAnchors(loadEnv({ NODE_ENV: 'production' }), [])).rejects.toThrow(
    /require S3/,
  );
  await expect(
    resolveWorkerAnchors(loadEnv({ VAJRA_ENV: 'staging', WORKER_ANCHOR_DIR: 'local' }), ['test']),
  ).rejects.toThrow(/require S3/);
  await expect(
    resolveWorkerAnchors(loadEnv({ WORKER_LEDGER_SIGNING_KEY_ID: 'k' }), ['test']),
  ).rejects.toThrow(/signing settings/);
  await expect(
    resolveWorkerAnchors(loadEnv({ LEDGER_S3_BUCKET: 'test-bucket' }), ['test']),
  ).rejects.toThrow(/all four/);
  await expect(resolveWorkerAnchors(loadEnv({}), [])).resolves.toBeUndefined();
});
