import type { ChatCompletionRequest } from '@vajra/shared-types';

export const SYNTHETIC_DEFAULT_MODEL = 'synthetic-eval-model-v1';

/**
 * Synthetic-only Phase 0 request fixtures.
 * Never place real personal data (Aadhaar, PAN, phone, bank, etc.) in fixtures.
 */
export function buildAllowedChatRequest(
  content = 'Summarize the difference between authentication and authorization.',
): ChatCompletionRequest {
  return {
    model: SYNTHETIC_DEFAULT_MODEL,
    messages: [{ role: 'user', content }],
    metadata: { purpose: 'phase0_eval_allowed' },
  };
}

export function buildBlockedByMarkerChatRequest(
  marker = '[VAJRA_TEST_BLOCK]',
): ChatCompletionRequest {
  return {
    model: SYNTHETIC_DEFAULT_MODEL,
    messages: [{ role: 'user', content: `Synthetic blocked request containing ${marker}` }],
    metadata: { purpose: 'phase0_eval_blocked_marker' },
  };
}

export function buildBlockedByPolicyTagChatRequest(): ChatCompletionRequest {
  return {
    model: SYNTHETIC_DEFAULT_MODEL,
    messages: [{ role: 'user', content: 'Synthetic blocked request via policy metadata tag.' }],
    metadata: {
      purpose: 'phase0_eval_blocked_tag',
      policyTag: 'phase0_blocked_fixture',
    },
  };
}

export function buildReviewRequiredChatRequest(): ChatCompletionRequest {
  return {
    model: SYNTHETIC_DEFAULT_MODEL,
    messages: [
      {
        role: 'user',
        content: 'Synthetic request requiring human approval [VAJRA_TEST_REVIEW]',
      },
    ],
    metadata: { purpose: 'phase0_eval_review' },
  };
}
