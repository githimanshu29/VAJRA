import type { GetObjectCommandOutput } from '@aws-sdk/client-s3';
import { ledgerAnchorRecordSchema } from '@vajra/shared-types';
import {
  AnchorImmutabilityError,
  computeAnchorReceiptHash,
  type AnchorWriteInput,
  type ExternalAnchorReceipt,
  type ExternalAnchorSink,
} from './anchor-sink.js';

const payloadSchema = ledgerAnchorRecordSchema.omit({
  id: true,
  externalAnchorUri: true,
  anchorReceiptHash: true,
  anchoredAt: true,
});
const dayMs = 86400000;
export interface S3AnchorConfig {
  readonly bucket: string;
  readonly region: string;
  readonly owner: string;
  readonly retentionDays: number;
}
function keyFor(input: AnchorWriteInput): string {
  return (
    'vajra/anchors/v1/' +
    input.tenantId +
    '/' +
    String(input.fromSeq) +
    '-' +
    String(input.toSeq) +
    '.json'
  );
}
function hasStatus(err: unknown, code: number): boolean {
  if (typeof err !== 'object' || err === null || !('$metadata' in err)) return false;
  const meta = err.$metadata;
  return (
    typeof meta === 'object' &&
    meta !== null &&
    'httpStatusCode' in meta &&
    meta.httpStatusCode === code
  );
}

// Use workload credentials. No caller-supplied destination, key or endpoint.
export async function createS3AnchorSink(config: S3AnchorConfig): Promise<ExternalAnchorSink> {
  const { GetObjectCommand, GetObjectLockConfigurationCommand, PutObjectCommand, S3Client } =
    await import('@aws-sdk/client-s3');
  const client = new S3Client({
    region: config.region,
    maxAttempts: 2,
    ignoreConfiguredEndpointUrls: true,
  });
  const common = { Bucket: config.bucket, ExpectedBucketOwner: config.owner };
  const bounded = () => ({ abortSignal: AbortSignal.timeout(8000) });
  const lock = await client.send(new GetObjectLockConfigurationCommand(common), bounded());
  if (lock.ObjectLockConfiguration?.ObjectLockEnabled !== 'Enabled')
    throw new Error('Ledger bucket requires S3 Object Lock.');
  const prefix = 's3://' + config.bucket + '/';
  async function load(key: string, version?: string): Promise<ExternalAnchorReceipt | null> {
    let obj: GetObjectCommandOutput;
    try {
      obj = await client.send(
        new GetObjectCommand({ ...common, Key: key, ...(version ? { VersionId: version } : {}) }),
        bounded(),
      );
    } catch (err) {
      if (hasStatus(err, 404)) return null;
      throw err;
    }
    if (
      !obj.Body ||
      !obj.ContentLength ||
      obj.ContentLength > 16384 ||
      !obj.VersionId ||
      obj.VersionId === 'null' ||
      (version !== undefined && obj.VersionId !== version) ||
      !obj.LastModified ||
      obj.ObjectLockMode !== 'COMPLIANCE' ||
      !obj.ObjectLockRetainUntilDate ||
      obj.ObjectLockRetainUntilDate.getTime() <= Date.now() ||
      obj.ObjectLockRetainUntilDate.getTime() <
        obj.LastModified.getTime() + config.retentionDays * dayMs
    ) {
      if (obj.Body && 'destroy' in obj.Body) obj.Body.destroy();
      throw new Error('Unverified S3 anchor version or retention.');
    }
    const data = payloadSchema.parse(JSON.parse(await obj.Body.transformToString('utf8')));
    if (keyFor(data) !== key || data.toSeq - data.fromSeq + 1 !== data.eventCount)
      throw new Error('Unexpected anchor range.');
    const anchorUri = prefix + key + '?versionId=' + encodeURIComponent(obj.VersionId);
    if (anchorUri.length > 512)
      throw new Error('S3 version identifier exceeds ledger URI capacity.');
    return {
      ...data,
      anchorUri,
      receiptHash: computeAnchorReceiptHash(data),
      storedAt: obj.LastModified.toISOString(),
    };
  }
  return {
    sinkId: 'aws-s3-object-lock',
    productionWorthy: true,
    async writeOnce(input) {
      const data = payloadSchema.parse(input);
      if (data.toSeq - data.fromSeq + 1 !== data.eventCount)
        throw new Error('Invalid anchor range.');
      const key = keyFor(data);
      let version: string | undefined;
      try {
        const put = await client.send(
          new PutObjectCommand({
            ...common,
            Key: key,
            Body: JSON.stringify(data),
            ContentType: 'application/json',
            ChecksumAlgorithm: 'SHA256',
            IfNoneMatch: '*',
            ObjectLockMode: 'COMPLIANCE',
            ObjectLockRetainUntilDate: new Date(Date.now() + config.retentionDays * dayMs + 60000),
          }),
          bounded(),
        );
        if (!put.VersionId || put.VersionId === 'null')
          throw new Error('Missing S3 object version.');
        version = put.VersionId;
      } catch (err) {
        // The write can succeed before a process restart or a database rollback.
        // Recover only a byte-equivalent signed payload under verified retention.
        if (!hasStatus(err, 412)) throw err;
      }
      const saved = await load(key, version);
      if (!saved || saved.receiptHash !== computeAnchorReceiptHash(data))
        throw new AnchorImmutabilityError(prefix + key);
      return saved;
    },
    async getByUri(uri) {
      if (!uri.startsWith(prefix) || uri.length > 512) return null;
      const match =
        /^(vajra\/anchors\/v1\/[0-9a-fA-F-]{36}\/\d+-\d+\.json)\?versionId=([^&#?]+)$/.exec(
          uri.slice(prefix.length),
        );
      if (!match?.[1] || !match[2]) return null;
      const version = decodeURIComponent(match[2]);
      if (version === 'null' || encodeURIComponent(version) !== match[2]) return null;
      return load(match[1], version);
    },
  };
}
