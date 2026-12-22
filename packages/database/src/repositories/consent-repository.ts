import { and, desc, eq } from 'drizzle-orm';
import type pg from 'pg';
import { cortexConsentSummarySchema, type CortexConsentSummary } from '@vajra/shared-types';
import { consentRecords } from '../schema/index.js';
import { withTenantTransaction } from '../tenant-context.js';

export interface ConsentLookupInput {
  readonly tenantId: string;
  readonly dataPrincipalRef: string | null;
  readonly purpose: string | null;
  readonly now?: Date | undefined;
}

export interface ConsentRepository {
  lookupConsentSummary(input: ConsentLookupInput): Promise<CortexConsentSummary>;
}

export interface ConsentSeedRecord {
  readonly tenantId: string;
  readonly subjectRef: string;
  readonly purpose: string;
  readonly status: 'granted' | 'withdrawn' | 'expired';
  readonly withdrawnAt?: Date | null | undefined;
  readonly expiresAt?: Date | null | undefined;
}

function evaluateConsentRow(
  row: {
    readonly status: 'granted' | 'withdrawn' | 'expired';
    readonly withdrawnAt: Date | null;
    readonly expiresAt: Date | null;
  } | null,
  purpose: string,
  now: Date,
): CortexConsentSummary {
  if (row === null) {
    return cortexConsentSummarySchema.parse({
      hasActiveConsent: false,
      consentStatus: 'missing',
      purpose,
      source: 'structured_db',
    });
  }
  if (row.status === 'withdrawn' || row.withdrawnAt !== null) {
    return cortexConsentSummarySchema.parse({
      hasActiveConsent: false,
      consentStatus: 'withdrawn',
      purpose,
      source: 'structured_db',
    });
  }
  if (
    row.status === 'expired' ||
    (row.expiresAt !== null && row.expiresAt.getTime() <= now.getTime())
  ) {
    return cortexConsentSummarySchema.parse({
      hasActiveConsent: false,
      consentStatus: 'expired',
      purpose,
      source: 'structured_db',
    });
  }
  return cortexConsentSummarySchema.parse({
    hasActiveConsent: true,
    consentStatus: 'granted',
    purpose,
    source: 'structured_db',
  });
}

/**
 * PostgreSQL/Drizzle read-only runtime repository for `public.consent_records`.
 * Executes strictly inside `withTenantTransaction` under `app_runtime` FORCE RLS.
 * Matches `subject_ref` only against keyed HMAC pseudonym `dp_v1_<64hex>` (never raw PII).
 */
export function createPostgresConsentRepository(pool: pg.Pool): ConsentRepository {
  return {
    async lookupConsentSummary(input: ConsentLookupInput): Promise<CortexConsentSummary> {
      if (input.dataPrincipalRef === null || input.purpose === null) {
        return cortexConsentSummarySchema.parse({
          hasActiveConsent: null,
          consentStatus: 'missing',
          purpose: input.purpose,
          source: 'not_checked',
        });
      }
      const principalRef = input.dataPrincipalRef;
      const purpose = input.purpose;
      const now = input.now ?? new Date();
      const row = await withTenantTransaction(pool, input.tenantId, async ({ db }) => {
        const rows = await db
          .select({
            status: consentRecords.status,
            withdrawnAt: consentRecords.withdrawnAt,
            expiresAt: consentRecords.expiresAt,
          })
          .from(consentRecords)
          .where(
            and(
              eq(consentRecords.tenantId, input.tenantId),
              eq(consentRecords.subjectRef, principalRef),
              eq(consentRecords.purpose, purpose),
            ),
          )
          .orderBy(desc(consentRecords.updatedAt), desc(consentRecords.createdAt))
          .limit(1);
        return rows[0] ?? null;
      });
      return evaluateConsentRow(row, purpose, now);
    },
  };
}

export function createInMemoryConsentRepository(
  seed: readonly ConsentSeedRecord[] = [],
): ConsentRepository {
  const map = new Map<string, ConsentSeedRecord>();
  for (const record of seed) {
    map.set(`${record.tenantId}:${record.subjectRef}:${record.purpose}`, record);
  }
  return {
    lookupConsentSummary(input: ConsentLookupInput): Promise<CortexConsentSummary> {
      if (input.dataPrincipalRef === null || input.purpose === null) {
        return Promise.resolve(
          cortexConsentSummarySchema.parse({
            hasActiveConsent: null,
            consentStatus: 'missing',
            purpose: input.purpose,
            source: 'not_checked',
          }),
        );
      }
      const row = map.get(`${input.tenantId}:${input.dataPrincipalRef}:${input.purpose}`);
      return Promise.resolve(
        evaluateConsentRow(
          row !== undefined
            ? {
                status: row.status,
                withdrawnAt: row.withdrawnAt ?? null,
                expiresAt: row.expiresAt ?? null,
              }
            : null,
          input.purpose,
          input.now ?? new Date(),
        ),
      );
    },
  };
}
