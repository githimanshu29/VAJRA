import crypto from 'node:crypto';
import { LEDGER_HASH_PATTERN } from '@vajra/shared-types';

const LEAF_PREFIX = Buffer.from([0x00]);
const INTERNAL_PREFIX = Buffer.from([0x01]);

function sha256Pair(prefix: Buffer, leftHex: string, rightHex?: string): string {
  const hash = crypto.createHash('sha256');
  hash.update(prefix);
  hash.update(Buffer.from(leftHex, 'hex'));
  if (rightHex !== undefined) {
    hash.update(Buffer.from(rightHex, 'hex'));
  }
  return hash.digest('hex');
}

/**
 * Computes a domain-separated binary SHA-256 Merkle root (`0x00` leaf prefix,
 * `0x01` internal node prefix) to prevent second-preimage attacks between leaves
 * and internal nodes.
 */
export function computeMerkleRoot(eventHashes: readonly string[]): string {
  if (eventHashes.length === 0) {
    throw new Error('Cannot compute Merkle root for an empty event list.');
  }
  for (const h of eventHashes) {
    if (!LEDGER_HASH_PATTERN.test(h)) {
      throw new Error('All Merkle leaves must be 64-char lowercase hex SHA-256 digests.');
    }
  }

  let level: string[] = eventHashes.map((h) => sha256Pair(LEAF_PREFIX, h));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      if (left === undefined) continue;
      const right = level[i + 1] ?? left;
      next.push(sha256Pair(INTERNAL_PREFIX, left, right));
    }
    level = next;
  }

  const root = level[0];
  if (root === undefined) {
    throw new Error('Merkle root computation produced no root hash.');
  }
  return root;
}
