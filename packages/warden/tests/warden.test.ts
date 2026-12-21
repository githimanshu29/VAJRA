import { describe, expect, it } from 'vitest';
import {
  applyMonotonicRecommendations,
  compareDecisions,
  evaluatePhase0Policy,
  isAtLeastAsRestrictive,
  maxRestriction,
  PHASE0_BLOCK_MARKER,
  PHASE0_BLOCK_POLICY_TAG,
  PHASE0_REVIEW_MARKER,
} from '@vajra/warden';

describe('@vajra/warden lattice and Phase 0 policy stub', () => {
  it('orders the decision lattice monotonically', () => {
    expect(compareDecisions('ALLOW_UNMODIFIED', 'ALLOW_REDACTED')).toBeLessThan(0);
    expect(compareDecisions('ALLOW_REDACTED', 'REQUIRE_HUMAN_APPROVAL')).toBeLessThan(0);
    expect(compareDecisions('REQUIRE_HUMAN_APPROVAL', 'BLOCK')).toBeLessThan(0);
    expect(compareDecisions('BLOCK', 'ALLOW_UNMODIFIED')).toBeGreaterThan(0);
    expect(isAtLeastAsRestrictive('BLOCK', 'ALLOW_REDACTED')).toBe(true);
    expect(isAtLeastAsRestrictive('ALLOW_UNMODIFIED', 'ALLOW_REDACTED')).toBe(false);
  });

  it('never relaxes a deterministic base decision', () => {
    expect(maxRestriction('BLOCK', ['ALLOW_UNMODIFIED', 'ALLOW_REDACTED'])).toBe('BLOCK');
    expect(maxRestriction('REQUIRE_HUMAN_APPROVAL', ['ALLOW_UNMODIFIED'])).toBe(
      'REQUIRE_HUMAN_APPROVAL',
    );
    expect(maxRestriction('ALLOW_UNMODIFIED', ['ALLOW_REDACTED'])).toBe('ALLOW_REDACTED');
    expect(maxRestriction('ALLOW_REDACTED')).toBe('ALLOW_REDACTED');
  });

  it('tightens monotonically when all agent recommendations are schema-valid', () => {
    const result = applyMonotonicRecommendations('ALLOW_UNMODIFIED', [
      'ALLOW_REDACTED',
      'REQUIRE_HUMAN_APPROVAL',
    ]);
    expect(result.decision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(result.failedClosed).toBe(false);
    expect(result.rejectedInvalidCount).toBe(0);

    const noRelax = applyMonotonicRecommendations('BLOCK', ['ALLOW_UNMODIFIED']);
    expect(noRelax.decision).toBe('BLOCK');
    expect(noRelax.failedClosed).toBe(false);
    expect(noRelax.rejectedInvalidCount).toBe(0);
  });

  it('fails closed to BLOCK when any recommendation fails schema validation', () => {
    const result = applyMonotonicRecommendations('ALLOW_UNMODIFIED', ['ALLOW_ALL_BYPASS']);
    expect(result.decision).toBe('BLOCK');
    expect(result.failedClosed).toBe(true);
    expect(result.rejectedInvalidCount).toBe(1);
  });

  it('blocks requests with the Phase 0 blocked policy tag or marker (NFKC/case-insensitive)', () => {
    const byTag = evaluatePhase0Policy({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'Benign text' }],
      metadata: { policyTag: PHASE0_BLOCK_POLICY_TAG },
    });
    expect(byTag.decision).toBe('BLOCK');
    expect(byTag.baseDecision).toBe('BLOCK');
    expect(byTag.ruleIds).toContain('VAJRA-P0-BLOCK-001');

    const byMarker = evaluatePhase0Policy({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: `test ${PHASE0_BLOCK_MARKER.toLowerCase()}` }],
    });
    expect(byMarker.decision).toBe('BLOCK');
    expect(byMarker.ruleIds).toContain('VAJRA-P0-BLOCK-002');
  });

  it('escalates review markers and lets block override review in multi-message inputs', () => {
    const reviewOnly = evaluatePhase0Policy({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: `Please check ${PHASE0_REVIEW_MARKER}` }],
    });
    expect(reviewOnly.decision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(reviewOnly.ruleIds).toContain('VAJRA-P0-REVIEW-001');

    const reviewThenBlock = evaluatePhase0Policy({
      model: 'synthetic-model-v1',
      messages: [
        { role: 'user', content: `First ${PHASE0_REVIEW_MARKER}` },
        { role: 'user', content: `Second ${PHASE0_BLOCK_MARKER}` },
      ],
    });
    expect(reviewThenBlock.decision).toBe('BLOCK');
    expect(reviewThenBlock.reasonCode).toBe('phase0_blocked_test_marker');
  });

  it('allows clean synthetic Phase 0 requests on the fast path', () => {
    const decision = evaluatePhase0Policy({
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'Explain zero-trust architecture.' }],
    });
    expect(decision.decision).toBe('ALLOW_UNMODIFIED');
    expect(decision.route).toBe('deterministic_fast_path');
    expect(decision.ruleIds).toEqual([]);
  });
});
