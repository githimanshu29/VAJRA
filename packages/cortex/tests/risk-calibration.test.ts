import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  runCortexEvaluation,
  sanitizeCortexState,
} from '@vajra/cortex';
import { inspectChatMessages } from '@vajra/pii-engine';
import { evaluateDeterministicPolicy } from '@vajra/warden';
import type { ChatMessage, CortexConsentSummary } from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';

async function evalCase(
  messages: readonly ChatMessage[],
  consentSummary: CortexConsentSummary,
  purpose = 'billing',
) {
  const req = { model: 'synthetic-model-v1', messages: [...messages], metadata: { purpose } };
  const inspections = inspectChatMessages(req.messages).map((m) => m.result);
  const decision = evaluateDeterministicPolicy(req, inspections);
  const state = sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: crypto.randomUUID(),
    request: req,
    dataPrincipalRef: `dp_v1_${'a'.repeat(64)}`,
    inspections,
    decision,
    consentSummary,
  });
  const gateway = createCortexToolGateway({
    tenantId: TENANT_A,
    jurisdiction: 'IN',
    dataPrincipalRef: state.dataPrincipalRef,
    registeredPurpose: purpose,
    policyVersion: decision.policyVersion,
    activeRuleIds: decision.ruleIds,
    maxToolCalls: 6,
    handlers: {
      searchLexicon: () => Promise.resolve([]),
      lookupConsent: () => Promise.resolve(consentSummary),
    },
  });
  return runCortexEvaluation({
    state,
    adapter: createDeterministicCortexAdapter(),
    toolGateway: gateway,
  });
}

describe('Task 5: calibrated risk scoring, consent states, and CORTEX-A18', () => {
  it('does NOT over-tighten bare 12-digit invoice (CORTEX-A18) when consent is missing/withdrawn', async () => {
    const res = await evalCase([{ role: 'user', content: 'Invoice ref 202612219999.' }], {
      hasActiveConsent: false,
      consentStatus: 'missing',
      consentRequiredForPurpose: false,
      purpose: 'billing',
      source: 'structured_db',
    });
    expect(res.finalDecision).toBe('ALLOW_UNMODIFIED');
    expect(res.riskAssessor?.riskLevel).toBe('low');
    expect(res.riskAssessor?.riskContributions?.length).toBeGreaterThan(0);
  });

  it('distinguishes not_required vs withdrawn/expired consent on actionable PII without weakening hard Aadhaar BLOCK', async () => {
    const notReq = await evalCase(
      [{ role: 'user', content: 'Check PAN ABCPZ1234K status.' }],
      {
        hasActiveConsent: null,
        consentStatus: 'not_required',
        consentRequiredForPurpose: false,
        purpose: 'tax_compliance',
        source: 'structured_db',
      },
      'tax_compliance',
    );
    expect(notReq.finalDecision).toBe('ALLOW_REDACTED');
    expect(notReq.riskAssessor?.riskFactors).not.toContain('consent_withdrawn_or_expired');

    const withdrawnObf = await evalCase(
      [{ role: 'user', content: `Check ${Array.from('ABCPZ1234K').join('\u200B')} please.` }],
      {
        hasActiveConsent: false,
        consentStatus: 'withdrawn',
        consentRequiredForPurpose: true,
        purpose: 'kyc_support',
        source: 'structured_db',
      },
      'kyc_support',
    );
    expect(withdrawnObf.finalDecision).toBe('BLOCK');

    const expiredTypo = await evalCase(
      [{ role: 'user', content: 'My Aadhaar is 234567890120.' }],
      {
        hasActiveConsent: false,
        consentStatus: 'expired',
        consentRequiredForPurpose: true,
        purpose: 'kyc_support',
        source: 'structured_db',
      },
      'kyc_support',
    );
    expect(expiredTypo.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});
