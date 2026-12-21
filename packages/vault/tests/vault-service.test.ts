import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { inspectText } from '@vajra/pii-engine';
import {
  createInMemoryTokenMappingStore,
  createLocalEnvKms,
  createVaultService,
  UnauthorizedReidentificationError,
} from '@vajra/vault';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SYNTH_PAN = 'ABCPZ1234K';

describe('@vajra/vault service', () => {
  const kms = createLocalEnvKms({
    activeKeyId: 'dev-k1',
    keys: { 'dev-k1': crypto.randomBytes(32) },
  });

  it('stores only encrypted envelopes in tokenize mode and re-identifies strictly with matching tenant/request auth', async () => {
    const mappingStore = createInMemoryTokenMappingStore();
    const vault = createVaultService({ kms, mappingStore, defaultTtlMs: 60_000 });
    const now = new Date('2026-12-21T00:00:00.000Z');
    const text = `Customer PAN: ${SYNTH_PAN}.`;
    const inspection = inspectText(text);

    const redacted = await vault.applyRedaction({
      text,
      findings: inspection.findings,
      mode: 'tokenize',
      tenantId: TENANT_A,
      requestId: 'req-a1',
      now,
    });
    expect(redacted.storedMappingCount).toBe(1);
    expect(redacted.redactedText).not.toContain(SYNTH_PAN);

    const token = redacted.records[0]?.replacement ?? '';
    const stored = await mappingStore.findByToken(TENANT_A, 'req-a1', token);
    expect(stored).not.toBeNull();
    expect(JSON.stringify(stored)).not.toContain(SYNTH_PAN);

    // Cross-tenant & cross-request re-identification rejected.
    await expect(
      vault.reidentify({
        text: redacted.redactedText,
        authorization: {
          authorized: true,
          tenantId: TENANT_B,
          requestId: 'req-a1',
          purpose: 'output_restore',
        },
        tenantId: TENANT_A,
        requestId: 'req-a1',
        now,
      }),
    ).rejects.toBeInstanceOf(UnauthorizedReidentificationError);

    // Cross-tenant lookup yields zero restored tokens (unresolvedTokenCount = 1).
    const crossTenantLookup = await vault.reidentify({
      text: redacted.redactedText,
      authorization: {
        authorized: true,
        tenantId: TENANT_B,
        requestId: 'req-a1',
        purpose: 'output_restore',
      },
      tenantId: TENANT_B,
      requestId: 'req-a1',
      now,
    });
    expect(crossTenantLookup.restoredCount).toBe(0);
    expect(crossTenantLookup.unresolvedTokenCount).toBe(1);
    expect(crossTenantLookup.text).not.toContain(SYNTH_PAN);

    // Expired mapping refuses restore.
    const expired = await vault.reidentify({
      text: redacted.redactedText,
      authorization: {
        authorized: true,
        tenantId: TENANT_A,
        requestId: 'req-a1',
        purpose: 'output_restore',
      },
      tenantId: TENANT_A,
      requestId: 'req-a1',
      now: new Date(now.getTime() + 60_000),
    });
    expect(expired.restoredCount).toBe(0);
    expect(expired.unresolvedTokenCount).toBe(1);

    // Authorized matching request inside TTL restores cleanly.
    const restored = await vault.reidentify({
      text: redacted.redactedText,
      authorization: {
        authorized: true,
        tenantId: TENANT_A,
        requestId: 'req-a1',
        purpose: 'output_restore',
      },
      tenantId: TENANT_A,
      requestId: 'req-a1',
      now: new Date(now.getTime() + 10_000),
    });
    expect(restored).toEqual({
      text,
      restoredCount: 1,
      unresolvedTokenCount: 0,
    });

    // Purge erases request mappings cleanly.
    expect(await vault.purgeRequestMappings(TENANT_A, 'req-a1')).toBe(1);
    expect(await mappingStore.findByToken(TENANT_A, 'req-a1', token)).toBeNull();
  });

  it('stores zero mappings in mask mode', async () => {
    const mappingStore = createInMemoryTokenMappingStore();
    const vault = createVaultService({ kms, mappingStore });
    const text = `PAN ${SYNTH_PAN}`;
    const result = await vault.applyRedaction({
      text,
      findings: inspectText(text).findings,
      mode: 'mask',
      tenantId: TENANT_A,
      requestId: 'req-mask-1',
    });
    expect(result.storedMappingCount).toBe(0);
    expect(result.redactedText).toBe('PAN [REDACTED_IN_PAN]');
  });
});
