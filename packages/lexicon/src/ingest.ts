import crypto from 'node:crypto';
import { inspectText } from '@vajra/pii-engine';
import {
  policyDocumentInputSchema,
  type EmbeddingMetadata,
  type PiiEntityType,
  type PolicyDocumentInput,
} from '@vajra/shared-types';
import { chunkPolicyDocument, type ChunkPolicyOptions, type PolicyChunkDraft } from './chunker.js';
import { validateEmbeddingVector, type EmbeddingProvider } from './embeddings.js';

export class PolicyPiiDetectedError extends Error {
  public readonly entityTypes: readonly PiiEntityType[];
  public readonly findingCount: number;

  constructor(entityTypes: readonly PiiEntityType[], findingCount: number) {
    super(
      `Refused policy ingestion: detected ${String(findingCount)} actionable PII finding(s) [${entityTypes.join(', ')}].`,
    );
    this.name = 'PolicyPiiDetectedError';
    this.entityTypes = entityTypes;
    this.findingCount = findingCount;
  }
}

export class InvalidPolicyLifecycleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidPolicyLifecycleError';
  }
}

export function normalizePolicyText(raw: string): string {
  return raw
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.replace(/[ \t]+$/g, ''))
    .join('\n')
    .trim();
}

export function computeContentHash(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export interface PreparedPolicyIngestion {
  readonly document: {
    readonly tenantId: string;
    readonly slug: string;
    readonly title: string;
    readonly jurisdiction: string;
    readonly classification: PolicyDocumentInput['classification'];
    readonly sourceUri: string;
    readonly sourceHash: string;
  };
  readonly version: {
    readonly versionNumber: number;
    readonly status: PolicyDocumentInput['status'];
    readonly contentHash: string;
    readonly effectiveFrom: Date;
    readonly effectiveUntil: Date | null;
    readonly approvedAt: Date | null;
  };
  readonly chunks: readonly PolicyChunkDraft[];
  readonly embeddings: readonly (readonly number[])[];
  readonly embeddingMetadata: EmbeddingMetadata;
}

export interface PreparePolicyIngestionOptions {
  readonly embeddingProvider: EmbeddingProvider;
  readonly maxChildChars?: number | undefined;
  readonly childOverlapChars?: number | undefined;
}

/**
 * Validates, normalizes, PII-screens, chunks, and embeds an approved policy document.
 * Rejects raw customer PII by default so personal data never enters semantic policy RAG.
 */
export async function preparePolicyIngestion(
  rawInput: unknown,
  options: PreparePolicyIngestionOptions,
): Promise<PreparedPolicyIngestion> {
  const parsed = policyDocumentInputSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new InvalidPolicyLifecycleError('Policy document input failed schema validation.');
  }
  const input = parsed.data;

  const effectiveFrom = new Date(input.effectiveFrom);
  const effectiveUntil = input.effectiveUntil !== undefined ? new Date(input.effectiveUntil) : null;
  const approvedAt = input.approvedAt !== undefined ? new Date(input.approvedAt) : null;

  if (effectiveUntil !== null && effectiveUntil.getTime() <= effectiveFrom.getTime()) {
    throw new InvalidPolicyLifecycleError('effectiveUntil must be strictly after effectiveFrom.');
  }
  if (input.status === 'approved' && approvedAt === null) {
    throw new InvalidPolicyLifecycleError('Approved policy versions require approvedAt.');
  }

  const normalized = normalizePolicyText(input.content);
  if (normalized.length === 0) {
    throw new InvalidPolicyLifecycleError('Policy content is empty after normalization.');
  }

  // Privacy gate: reject accidental ingestion of actionable personal identifiers.
  const inspection = inspectText(normalized);
  const actionable = inspection.findings.filter(
    (finding) =>
      finding.validationStatus === 'valid' ||
      (finding.entityType === 'IN_BANK_ACCOUNT' && finding.validationStatus === 'unknown'),
  );
  if (actionable.length > 0) {
    const types = [...new Set(actionable.map((finding) => finding.entityType))].sort();
    throw new PolicyPiiDetectedError(types, actionable.length);
  }

  const contentHash = computeContentHash(normalized);
  const chunkOptions: ChunkPolicyOptions = {
    sourceType: input.sourceType,
    maxChildChars: options.maxChildChars,
    childOverlapChars: options.childOverlapChars,
  };
  const chunks = chunkPolicyDocument(normalized, chunkOptions);
  if (chunks.length === 0) {
    throw new InvalidPolicyLifecycleError('Policy produced zero indexable chunks.');
  }

  const embedInputs = chunks.map((chunk) =>
    chunk.sectionPath.length > 0 ? `${chunk.sectionPath}\n${chunk.content}` : chunk.content,
  );
  const embeddings = await options.embeddingProvider.embed(embedInputs);
  if (embeddings.length !== chunks.length) {
    throw new Error('Embedding provider returned unexpected vector count.');
  }
  for (const vec of embeddings) {
    validateEmbeddingVector(vec, options.embeddingProvider.metadata.embeddingDimension);
  }

  return {
    document: {
      tenantId: input.tenantId,
      slug: input.slug,
      title: input.title,
      jurisdiction: input.jurisdiction,
      classification: input.classification,
      sourceUri: input.sourceUri,
      sourceHash: contentHash,
    },
    version: {
      versionNumber: input.versionNumber,
      status: input.status,
      contentHash,
      effectiveFrom,
      effectiveUntil,
      approvedAt,
    },
    chunks,
    embeddings,
    embeddingMetadata: options.embeddingProvider.metadata,
  };
}
