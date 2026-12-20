import { describe, expect, it } from 'vitest';
import {
  chatCompletionRequestSchema,
  DECISION_LATTICE_ORDER,
  formatSafeZodIssues,
} from '@vajra/shared-types';

describe('@vajra/shared-types schemas', () => {
  it('defines the monotonic decision lattice in strict ascending order', () => {
    expect(DECISION_LATTICE_ORDER).toEqual([
      'ALLOW_UNMODIFIED',
      'ALLOW_REDACTED',
      'REQUIRE_HUMAN_APPROVAL',
      'BLOCK',
    ]);
  });

  it('accepts valid OpenAI-compatible subset chat completion requests', () => {
    const parsed = chatCompletionRequestSchema.safeParse({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'Hello VAJRA' }],
      temperature: 0.2,
      max_tokens: 128,
      stream: false,
      metadata: { purpose: 'unit_test' },
    });
    expect(parsed.success).toBe(true);
  });

  it('rejects unknown top-level properties and streaming=true', () => {
    const withUnknown = chatCompletionRequestSchema.safeParse({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'Hello' }],
      tenantId: 'untrusted-client-tenant-id',
    });
    expect(withUnknown.success).toBe(false);

    const withStream = chatCompletionRequestSchema.safeParse({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'Hello' }],
      stream: true,
    });
    expect(withStream.success).toBe(false);
  });

  it('formats Zod issues without echoing raw input values', () => {
    const canary = 'SENSITIVE_SYNTHETIC_CANARY_98765';
    const parsed = chatCompletionRequestSchema.safeParse({
      model: canary,
      messages: [{ role: 'user', content: canary }],
      unexpectedField: canary,
    });
    expect(parsed.success).toBe(false);
    if (!parsed.success) {
      const issues = formatSafeZodIssues(parsed.error);
      expect(issues.length).toBeGreaterThan(0);
      expect(JSON.stringify(issues)).not.toContain(canary);
    }
  });
});
