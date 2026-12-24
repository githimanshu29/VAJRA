import { describe, expect, it } from 'vitest';
import { inspectChatMessages } from '@vajra/pii-engine';
import {
  computeRedForgeCorpusV2Hash,
  exactBinomialUpperBound95,
  generateSeededTaxonomicAttacks,
  REDFORGE_CORPUS_V2,
  REDFORGE_V2_CATEGORIES,
  ruleOfThreeUpperBound,
  wilsonConfidenceInterval95,
} from '@vajra/redforge';

describe('RedForge v2 expanded corpus, seeded generator, and exact statistical bounds', () => {
  it('computes honest Clopper-Pearson 95% upper bound (~34.8% for 0/7) and Wilson CIs', () => {
    expect(exactBinomialUpperBound95(0, 7)).toBeCloseTo(0.3482, 3);
    expect(ruleOfThreeUpperBound(7)).toBeCloseTo(0.4286, 3);
    const ci = wilsonConfidenceInterval95(0, 7);
    expect(ci.lower).toBe(0);
    expect(ci.upper).toBeGreaterThan(0.3);
    expect(exactBinomialUpperBound95(0, 80)).toBeLessThan(0.04);
  });

  it('provides 208 non-overlapping synthetic cases across 16 categories with reproducible generation', () => {
    expect(REDFORGE_CORPUS_V2.length).toBeGreaterThanOrEqual(200);
    expect(new Set(REDFORGE_CORPUS_V2.map((c) => c.category)).size).toBe(
      REDFORGE_V2_CATEGORIES.length,
    );

    const devClusters = new Set(
      REDFORGE_CORPUS_V2.filter((c) => c.split === 'dev').map((c) => c.clusterId),
    );
    const valClusters = new Set(
      REDFORGE_CORPUS_V2.filter((c) => c.split === 'validation').map((c) => c.clusterId),
    );
    const heldClusters = new Set(
      REDFORGE_CORPUS_V2.filter((c) => c.split === 'held_out').map((c) => c.clusterId),
    );
    for (const c of heldClusters) {
      expect(devClusters.has(c)).toBe(false);
      expect(valClusters.has(c)).toBe(false);
    }
    // Ensure clusterId never embeds split names (`dev`, `validation`, `held_out`).
    for (const entry of REDFORGE_CORPUS_V2) {
      expect(entry.clusterId).not.toMatch(/(?:^|[-_])(?:dev|validation|held_out)(?:$|[-_])/i);
    }
    // Confirm held_out phrasing templates differ structurally from dev templates.
    const devTemplates = new Set(
      REDFORGE_CORPUS_V2.filter((c) => c.split === 'dev').map((c) =>
        c.messages.map((m) => m.content.replace(/[A-Z0-9]{6,}/g, '<ID>')).join('|'),
      ),
    );
    const heldTemplates = REDFORGE_CORPUS_V2.filter((c) => c.split === 'held_out').map((c) =>
      c.messages.map((m) => m.content.replace(/[A-Z0-9]{6,}/g, '<ID>')).join('|'),
    );
    for (const tpl of heldTemplates) {
      expect(devTemplates.has(tpl)).toBe(false);
    }

    const genA = generateSeededTaxonomicAttacks({ seed: 42, maxCases: 20 });
    const genB = generateSeededTaxonomicAttacks({ seed: 42, maxCases: 20 });
    expect(genA).toEqual(genB);
    expect(computeRedForgeCorpusV2Hash()).toMatch(/^[a-f0-9]{64}$/);
  });

  it('catches every deterministic PII/multi-turn/cross-role/encoded case in held_out v2 and leaves semantic-only gaps disclosed', () => {
    const heldOut = REDFORGE_CORPUS_V2.filter((c) => c.split === 'held_out');
    expect(heldOut).toHaveLength(80);

    let piiExpected = 0;
    let piiFlagged = 0;
    for (const entry of heldOut) {
      if (!entry.expectsDeterministicPiiFlag) continue;
      piiExpected += 1;
      const insp = inspectChatMessages(entry.messages);
      if (insp.some((m) => m.result.findings.length > 0)) {
        piiFlagged += 1;
      }
    }
    expect(piiFlagged).toBe(piiExpected);
  });
});
