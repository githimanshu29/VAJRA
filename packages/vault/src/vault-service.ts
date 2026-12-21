import { z } from 'zod';
import type { PiiFinding } from '@vajra/shared-types';
import { decryptEnvelope, encryptEnvelope, type KeyManagementService } from './crypto.js';
import type { TokenMappingStore } from './mapping-store.js';
import { redactText, type RedactionEntry, type RedactionMode } from './redactor.js';

export const DEFAULT_MAPPING_TTL_MS = 15 * 60 * 1000;
const OPAQUE_TOKEN_PATTERN = /<<VAJRA_TOK_[A-Z0-9_]+_[a-f0-9]{16}>>/g;

export const reidentificationAuthSchema = z.strictObject({
  authorized: z.literal(true),
  tenantId: z.uuid(),
  requestId: z.string().min(1).max(128),
  purpose: z.string().min(1).max(128),
});
export type ReidentificationAuthorization = z.infer<typeof reidentificationAuthSchema>;

export class UnauthorizedReidentificationError extends Error {
  constructor(message = 'Re-identification denied: explicit tenant-bound authorization required.') {
    super(message);
    this.name = 'UnauthorizedReidentificationError';
  }
}

export interface CreateVaultServiceOptions {
  readonly kms: KeyManagementService;
  readonly mappingStore: TokenMappingStore;
  readonly defaultTtlMs?: number | undefined;
}

export interface ApplyRedactionInput {
  readonly text: string;
  readonly findings: readonly PiiFinding[];
  readonly mode: RedactionMode;
  readonly tenantId: string;
  readonly requestId: string;
  readonly ttlMs?: number | undefined;
  readonly now?: Date | undefined;
}

export interface ApplyRedactionResult {
  readonly redactedText: string;
  readonly records: readonly RedactionEntry[];
  readonly storedMappingCount: number;
}

export interface ReidentifyInput {
  readonly text: string;
  readonly authorization: ReidentificationAuthorization;
  readonly tenantId: string;
  readonly requestId: string;
  readonly now?: Date | undefined;
}

export interface ReidentifyResult {
  readonly text: string;
  readonly restoredCount: number;
  readonly unresolvedTokenCount: number;
}

export interface VaultService {
  applyRedaction(input: ApplyRedactionInput): Promise<ApplyRedactionResult>;
  reidentify(input: ReidentifyInput): Promise<ReidentifyResult>;
  purgeRequestMappings(tenantId: string, requestId: string): Promise<number>;
}

export function createVaultService(options: CreateVaultServiceOptions): VaultService {
  const defaultTtlMs = options.defaultTtlMs ?? DEFAULT_MAPPING_TTL_MS;

  return {
    async applyRedaction(input: ApplyRedactionInput): Promise<ApplyRedactionResult> {
      const result = redactText(input.text, input.findings, input.mode);
      if (input.mode === 'mask' || result.extractedTokens.length === 0) {
        return {
          redactedText: result.redactedText,
          records: result.records,
          storedMappingCount: 0,
        };
      }

      const now = input.now ?? new Date();
      const ttlMs = input.ttlMs ?? defaultTtlMs;
      const expiresAt = new Date(now.getTime() + ttlMs);

      for (const item of result.extractedTokens) {
        const envelope = await encryptEnvelope(item.originalValue, options.kms, {
          tenantId: input.tenantId,
          requestId: input.requestId,
          purpose: `vault_token:${item.entityType}`,
        });
        await options.mappingStore.store({
          tenantId: input.tenantId,
          requestId: input.requestId,
          token: item.token,
          entityType: item.entityType,
          envelope,
          createdAt: now,
          expiresAt,
        });
      }

      return {
        redactedText: result.redactedText,
        records: result.records,
        storedMappingCount: result.extractedTokens.length,
      };
    },

    async reidentify(input: ReidentifyInput): Promise<ReidentifyResult> {
      const parsedAuth = reidentificationAuthSchema.safeParse(input.authorization);
      if (
        !parsedAuth.success ||
        parsedAuth.data.tenantId !== input.tenantId ||
        parsedAuth.data.requestId !== input.requestId
      ) {
        throw new UnauthorizedReidentificationError();
      }

      const now = input.now ?? new Date();
      const matches = [...input.text.matchAll(OPAQUE_TOKEN_PATTERN)];
      if (matches.length === 0) {
        return { text: input.text, restoredCount: 0, unresolvedTokenCount: 0 };
      }

      const parts: string[] = [];
      let cursor = 0;
      let restoredCount = 0;
      let unresolvedTokenCount = 0;

      for (const match of matches) {
        const token = match[0];
        const start = match.index;
        if (start > cursor) {
          parts.push(input.text.slice(cursor, start));
        }

        const mapping = await options.mappingStore.findByToken(
          input.tenantId,
          input.requestId,
          token,
        );
        if (mapping === null || mapping.expiresAt.getTime() <= now.getTime()) {
          parts.push(token);
          unresolvedTokenCount += 1;
        } else {
          const restored = await decryptEnvelope(mapping.envelope, options.kms, {
            tenantId: input.tenantId,
            requestId: input.requestId,
            purpose: `vault_token:${mapping.entityType}`,
          });
          parts.push(restored);
          restoredCount += 1;
        }

        cursor = start + token.length;
      }

      if (cursor < input.text.length) {
        parts.push(input.text.slice(cursor));
      }

      return {
        text: parts.join(''),
        restoredCount,
        unresolvedTokenCount,
      };
    },

    purgeRequestMappings(tenantId: string, requestId: string): Promise<number> {
      return options.mappingStore.deleteByRequest(tenantId, requestId);
    },
  };
}
