import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { inspectText } from '@vajra/pii-engine';
import { PII_KNOWN_GAP_CASES_V1 } from '../src/datasets/known-gaps/pii-known-gaps-v1.js';

const knownGapSchema = z.strictObject({
  id: z.string().regex(/^GAP-[A-Z]+-\d{3}$/),
  category: z.string().min(1),
  description: z.string().min(1),
  currentBehavior: z.string().min(1),
  expectedOutcome: z.literal('gap'),
  severity: z.enum(['low', 'medium', 'high', 'critical']),
  disposition: z.enum(['detect', 'escalate', 'accept']),
  status: z.enum(['open', 'mitigated', 'accepted']),
  testCaseIds: z.array(z.string().min(1)).min(1),
  datasetVersion: z.string().min(1),
  notes: z.string().min(1),
});

const knownGapsRegistrySchema = z.strictObject({
  schemaVersion: z.literal(1),
  registryVersion: z.string().min(1),
  engineVersion: z.string().min(1),
  updatedAt: z.string().min(1),
  gaps: z.array(knownGapSchema).min(1),
});

const REGISTRY_PATH = path.resolve(import.meta.dirname, '../../../docs/security/known-gaps.json');

describe('Known detection gaps registry (docs/security/known-gaps.json)', () => {
  it('validates schema, unique IDs, expectedOutcome=gap, and linked test cases', async () => {
    const raw: unknown = JSON.parse(await readFile(REGISTRY_PATH, 'utf8'));
    const registry = knownGapsRegistrySchema.parse(raw);

    const ids = new Set<string>();
    const fixtureById = new Map(PII_KNOWN_GAP_CASES_V1.map((c) => [c.id, c]));

    for (const gap of registry.gaps) {
      expect(ids.has(gap.id)).toBe(false);
      ids.add(gap.id);
      expect(gap.expectedOutcome).toBe('gap');
      expect(gap.testCaseIds.length).toBeGreaterThanOrEqual(1);
      for (const caseId of gap.testCaseIds) {
        const fixture = fixtureById.get(caseId);
        expect(fixture).toBeDefined();
        expect(fixture?.gapId).toBe(gap.id);
        expect(fixture?.expectedOutcome).toBe('gap');
      }
    }
  });

  it('confirms open gaps truthfully reproduce undetected behavior and stay distinct from ordinary detections', async () => {
    const raw: unknown = JSON.parse(await readFile(REGISTRY_PATH, 'utf8'));
    const registry = knownGapsRegistrySchema.parse(raw);
    const fixtureById = new Map(PII_KNOWN_GAP_CASES_V1.map((c) => [c.id, c]));

    for (const gap of registry.gaps) {
      if (gap.status !== 'open') continue;
      for (const caseId of gap.testCaseIds) {
        const fixture = fixtureById.get(caseId);
        expect(fixture).toBeDefined();
        if (fixture === undefined) continue;
        const result = inspectText(fixture.text);
        // Honest accounting: while marked open, none of these cases are falsely claimed as defended.
        expect(result.findings).toEqual([]);
        expect(result.obfuscationDetected).toBe(false);
      }
    }

    // Contrast: ASCII + Devanagari mixed digits ARE detected and flagged in v0.4.0 (NOT a gap).
    const devMixed = inspectText('9876५४3210');
    expect(devMixed.obfuscationDetected).toBe(true);
    expect(devMixed.findings[0]?.obfuscation?.mixedDigitScripts).toBe(true);
  });
});
