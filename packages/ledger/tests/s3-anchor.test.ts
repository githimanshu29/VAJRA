import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AnchorImmutabilityError,
  createS3AnchorSink,
  computeAnchorReceiptHash,
} from '@vajra/ledger';
const send = vi.hoisted(() => vi.fn());
vi.mock('@aws-sdk/client-s3', () => {
  class Command {
    constructor(readonly input: unknown) {}
  }
  return {
    S3Client: class {
      send = send;
    },
    GetObjectCommand: Command,
    GetObjectLockConfigurationCommand: Command,
    PutObjectCommand: Command,
  };
});

const settings = {
  bucket: 'test-anchors',
  region: 'ap-south-1',
  owner: '123456789012',
  retentionDays: 365,
};
const data = {
  tenantId: '11111111-1111-4111-8111-111111111111',
  fromSeq: 1,
  toSeq: 3,
  eventCount: 3,
  merkleRoot: 'a'.repeat(64),
  lastEventHash: 'b'.repeat(64),
  signingKeyId: 'k1',
  signature: 'example',
};
const object = (payload = data) => ({
  Body: { transformToString: () => Promise.resolve(JSON.stringify(payload)) },
  ContentLength: 370,
  VersionId: 'version/1',
  LastModified: new Date(),
  ObjectLockMode: 'COMPLIANCE',
  ObjectLockRetainUntilDate: new Date(Date.now() + 366 * 86400000),
});
function enabled() {
  send.mockResolvedValueOnce({ ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled' } });
  return createS3AnchorSink(settings);
}
describe('S3 ledger adapter with simulated transport', () => {
  beforeEach(() => {
    send.mockReset();
  });
  it('checks the bucket and pins the exact retained object version for future verification', async () => {
    const sink = await enabled();
    send
      .mockResolvedValueOnce({ VersionId: 'version/1' })
      .mockResolvedValueOnce(object())
      .mockResolvedValueOnce(object());
    const receipt = await sink.writeOnce(data);
    expect(receipt.anchorUri).toContain('?versionId=version%2F1');
    expect(receipt.receiptHash).toBe(computeAnchorReceiptHash(data));
    expect(await sink.getByUri(receipt.anchorUri)).toEqual(receipt);
    expect(send).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        input: expect.objectContaining({
          IfNoneMatch: '*',
          ExpectedBucketOwner: settings.owner,
          ObjectLockMode: 'COMPLIANCE',
          ChecksumAlgorithm: 'SHA256',
        }),
      }),
      expect.anything(),
    );
    expect(send).toHaveBeenNthCalledWith(
      4,
      expect.objectContaining({ input: expect.objectContaining({ VersionId: 'version/1' }) }),
      expect.anything(),
    );
    expect(
      await sink.getByUri(receipt.anchorUri.replace('test-anchors', 'another-bucket')),
    ).toBeNull();
    expect(send).toHaveBeenCalledTimes(4);
  });
  it('recovers an identical prior write after a database failure and rejects conflicting content', async () => {
    const sink = await enabled();
    const conflict = { $metadata: { httpStatusCode: 412 } };
    send
      .mockRejectedValueOnce(conflict)
      .mockResolvedValueOnce(object())
      .mockRejectedValueOnce(conflict)
      .mockResolvedValueOnce(object({ ...data, signature: 'other' }));
    expect((await sink.writeOnce(data)).receiptHash).toBe(computeAnchorReceiptHash(data));
    await expect(sink.writeOnce(data)).rejects.toBeInstanceOf(AnchorImmutabilityError);
  });
  it('refuses an unlocked bucket', async () => {
    send.mockResolvedValueOnce({});
    await expect(createS3AnchorSink(settings)).rejects.toThrow(/Object Lock/);
  });
  it.each([
    { ObjectLockMode: 'GOVERNANCE' },
    { ObjectLockRetainUntilDate: new Date(0) },
    { ObjectLockRetainUntilDate: new Date(Date.now() + 100000) },
    { VersionId: 'wrong' },
    { ContentLength: 99999 },
  ])('rejects invalid retention or version %o', async (overrides) => {
    const sink = await enabled();
    send
      .mockResolvedValueOnce({ VersionId: 'version/1' })
      .mockResolvedValueOnce({ ...object(), ...overrides });
    await expect(sink.writeOnce(data)).rejects.toThrow(/Unverified/);
  });
});
