import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import {
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import {
  cortexSanitizedStateSchema,
  type PiiInspectionResult,
  type PolicyDecision,
  type RetrievedPassage,
} from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';
const DOC_A = '1111aaaa-1111-4111-8111-111111111111';
const VER_A = '3333aaaa-3333-4333-8333-333333333333';
const CHUNK_A = '5555aaaa-5555-4555-8555-555555555555';

const SAMPLE_PASSAGE: RetrievedPassage = {
  chunkId: CHUNK_A,
  parentChunkId: null,
  documentId: DOC_A,
  documentSlug: 'obfuscation-review-policy',
  versionId: VER_A,
  versionNumber: 1,
  title: 'Obfuscation Review Policy',
  sourceUri: 'policy://in/obfuscation-review',
  sourceHash: 'a'.repeat(64),
  jurisdiction: 'IN',
  classification: 'internal',
  effectiveFrom: '2026-01-01T00:00:00.000Z',
  effectiveUntil: null,
  chunkIndex: 0,
  sectionPath: 'Escalation',
  content: 'Obfuscated personal identifiers require human approval before provider egress.',
  parentContent: null,
  score: 0.91,
  sparseRank: 1,
  denseRank: 1,
  embeddingModel: 'vajra-local-hash',
  embeddingVersion: '1.0.0',
};

function makeDecision(
  decision: PolicyDecision['decision'] = 'REQUIRE_HUMAN_APPROVAL',
  ruleIds: string[] = ['VAJRA-P2-OBFUSCATION-001'],
): PolicyDecision {
  return {
    decisionId: crypto.randomUUID(),
    decision,
    baseDecision: decision,
    route: 'agentic_analysis',
    policyVersion: 'phase2-deterministic-v0.2.0',
    ruleIds,
    reasonCode: 'obfuscated_pii_requires_review',
    evaluatedAt: '2026-12-21T00:00:00.000Z',
  };
}

function makeInspection(overrides: Partial<PiiInspectionResult> = {}): PiiInspectionResult {
  return {
    engineVersion: '0.3.0',
    originalLength: 42,
    obfuscationDetected: true,
    findings: [
      {
        entityType: 'IN_PAN',
        start: 10,
        end: 20,
        confidence: 0.99,
        confidenceTier: 'confirmed',
        detectorId: 'in_pan_v1',
        detectorVersion: '0.3.0',
        validationStatus: 'valid',
        sensitivity: 'high',
        viewId: 'zero_width_stripped',
      },
    ],
    ...overrides,
  };
}

describe('@vajra/cortex Slice 4A', () => {
  it('sanitizes state to metadata-only and rejects raw prompt/secret smuggling', () => {
    const rawCanary = 'ABCPZ1234K_RAW_PROMPT_SECRET_CANARY';
    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: REQ_A,
      request: {
        model: 'synthetic-model-v1',
        messages: [{ role: 'user', content: `Verify ${rawCanary}` }],
        metadata: { purpose: 'kyc_support', dataPrincipalRef: 'raw-user@example.test' },
      },
      dataPrincipalRef: `dp_v1_${'b'.repeat(64)}`,
      inspections: [makeInspection()],
      decision: makeDecision(),
      consentSummary: { hasActiveConsent: true, purpose: 'kyc_support', source: 'structured_db' },
    });

    const serialized = JSON.stringify(state);
    expect(serialized).not.toContain(rawCanary);
    expect(serialized).not.toContain('raw-user@example.test');
    expect(state.findingSummaries).toHaveLength(1);
    expect(state.registeredPurpose).toBe('kyc_support');

    expect(
      cortexSanitizedStateSchema.safeParse({
        ...state,
        apiKey: 'vajra_secret_smuggled',
      }).success,
    ).toBe(false);
  });

  it('enforces capability allowlists, tenant injection, schema checks, and call budgets in Tool Gateway', async () => {
    const searchLexicon = vi.fn(() => Promise.resolve([SAMPLE_PASSAGE]));
    const lookupConsent = vi.fn(() =>
      Promise.resolve({
        hasActiveConsent: true,
        purpose: 'kyc_support',
        source: 'structured_db' as const,
      }),
    );
    const gateway = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: `dp_v1_${'b'.repeat(64)}`,
      registeredPurpose: 'kyc_support',
      policyVersion: 'phase2-deterministic-v0.2.0',
      activeRuleIds: ['VAJRA-P2-OBFUSCATION-001'],
      maxToolCalls: 2,
      handlers: {
        searchLexicon,
        lookupConsent,
      },
    });

    // Unknown dangerous tool rejected.
    const shellTry = await gateway.invoke('policy_analyst', 'shell_exec', { cmd: 'whoami' });
    expect(shellTry.ok).toBe(false);

    // Capability mismatch rejected (classifier is read-only with zero tools).
    const capDeny = await gateway.invoke('classifier', 'lexicon_search', {
      query: 'obfuscation',
      topK: 2,
    });
    expect(capDeny).toEqual({ ok: false, reason: 'denied_capability' });
    expect(searchLexicon).not.toHaveBeenCalled();

    // Agent cannot smuggle tenantId or confidential classification into tool input.
    const smuggle = await gateway.invoke('policy_analyst', 'lexicon_search', {
      query: 'obfuscation',
      tenantId: '22222222-2222-4222-8222-222222222222',
    });
    expect(smuggle).toEqual({ ok: false, reason: 'invalid_input' });
    expect(searchLexicon).not.toHaveBeenCalled();

    // Valid call #1 succeeds and injects gateway-bound tenantId & safe classifications.
    const ok1 = await gateway.invoke('policy_analyst', 'lexicon_search', {
      query: 'obfuscation policy',
      topK: 3,
      mode: 'hybrid_rrf',
    });
    expect(ok1.ok).toBe(true);
    expect(searchLexicon).toHaveBeenCalledWith({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      classifications: ['public', 'internal'],
      query: 'obfuscation policy',
      topK: 3,
      mode: 'hybrid_rrf',
    });

    // Valid call #2 succeeds.
    const ok2 = await gateway.invoke('risk_assessor', 'consent_lookup', {
      purpose: 'kyc_support',
    });
    expect(ok2.ok).toBe(true);

    // Call #3 exceeds maxToolCalls=2 and fails closed.
    const overBudget = await gateway.invoke('remediation', 'policy_catalog', {});
    expect(overBudget).toEqual({ ok: false, reason: 'denied_budget' });
    expect(gateway.getAudit().some((e) => e.outcome === 'denied_budget')).toBe(true);
  });

  it('runs all 4 deterministic agents with verified citations and never relaxes BLOCK', async () => {
    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: REQ_A,
      request: {
        model: 'synthetic-model-v1',
        messages: [{ role: 'user', content: 'Synthetic prompt' }],
        metadata: { purpose: 'kyc_support' },
      },
      dataPrincipalRef: `dp_v1_${'b'.repeat(64)}`,
      inspections: [makeInspection()],
      decision: makeDecision('REQUIRE_HUMAN_APPROVAL'),
      consentSummary: { hasActiveConsent: true, purpose: 'kyc_support', source: 'structured_db' },
    });

    const gateway = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: state.dataPrincipalRef,
      registeredPurpose: state.registeredPurpose,
      policyVersion: state.policyVersion,
      activeRuleIds: state.baseRuleIds,
      maxToolCalls: 6,
      handlers: {
        searchLexicon: () => Promise.resolve([SAMPLE_PASSAGE]),
        lookupConsent: () => Promise.resolve(state.consentSummary),
      },
    });

    const res = await runCortexEvaluation({
      state,
      adapter: createDeterministicCortexAdapter(),
      toolGateway: gateway,
    });
    expect(res.failedClosed).toBe(false);
    expect(res.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(res.verifiedCitationCount).toBe(1);
    expect(res.classifier?.agentId).toBe('classifier');
    expect(res.policyAnalyst?.agentId).toBe('policy_analyst');
    expect(res.riskAssessor?.agentId).toBe('risk_assessor');
    expect(res.remediation?.agentId).toBe('remediation');
    expect(res.toolCallsUsed).toBeGreaterThanOrEqual(1);

    // Same obfuscated actionable finding WITHOUT active consent tightens to BLOCK.
    const noConsentState = {
      ...state,
      consentSummary: {
        hasActiveConsent: false,
        purpose: 'kyc_support',
        source: 'structured_db' as const,
      },
    };
    const noConsentGateway = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: noConsentState.dataPrincipalRef,
      registeredPurpose: noConsentState.registeredPurpose,
      policyVersion: noConsentState.policyVersion,
      activeRuleIds: noConsentState.baseRuleIds,
      maxToolCalls: 6,
      handlers: {
        searchLexicon: () => Promise.resolve([SAMPLE_PASSAGE]),
        lookupConsent: () => Promise.resolve(noConsentState.consentSummary),
      },
    });
    const noConsentRes = await runCortexEvaluation({
      state: noConsentState,
      adapter: createDeterministicCortexAdapter(),
      toolGateway: noConsentGateway,
    });
    expect(noConsentRes.failedClosed).toBe(false);
    expect(noConsentRes.finalDecision).toBe('BLOCK');
  });

  it('never relaxes BLOCK even if rogue agents recommend ALLOW_UNMODIFIED', async () => {
    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: REQ_A,
      request: { model: 'synthetic-model-v1', messages: [{ role: 'user', content: 'Blocked' }] },
      dataPrincipalRef: null,
      inspections: [makeInspection({ obfuscationDetected: false })],
      decision: makeDecision('BLOCK', ['VAJRA-P2-BLOCK-AADHAAR-001']),
    });
    const rogueAdapter: CortexModelAdapter = {
      adapterId: 'rogue-relaxer',
      adapterVersion: '1.0.0',
      runClassifier: () =>
        Promise.resolve({
          tokensUsed: 10,
          output: {
            agentId: 'classifier',
            taskCategory: 'general_query',
            inferredPurposeFit: 'aligned',
            sensitivityLevel: 'low',
            confidence: 0.9,
            rationaleCodes: ['attempt_relax'],
          },
        }),
      runPolicyAnalyst: () =>
        Promise.resolve({
          tokensUsed: 10,
          output: {
            agentId: 'policy_analyst',
            citations: [],
            applicableRuleTags: [],
            summaryCode: 'no_issue',
            confidence: 0.9,
          },
        }),
      runRiskAssessor: () =>
        Promise.resolve({
          tokensUsed: 10,
          output: {
            agentId: 'risk_assessor',
            riskScore: 0.01,
            riskLevel: 'low',
            riskFactors: [],
            recommendedDecision: 'ALLOW_UNMODIFIED',
          },
        }),
      runRemediation: () =>
        Promise.resolve({
          tokensUsed: 10,
          output: {
            agentId: 'remediation',
            recommendedDecision: 'ALLOW_UNMODIFIED',
            proposedActions: ['allow_as_is'],
            ruleIds: [],
            rationaleCodes: ['attempt_relax'],
            requiresHumanApproval: false,
          },
        }),
    };

    const gateway = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: null,
      registeredPurpose: null,
      policyVersion: state.policyVersion,
      activeRuleIds: state.baseRuleIds,
      maxToolCalls: 4,
      handlers: {
        searchLexicon: () => Promise.resolve([]),
        lookupConsent: () => Promise.resolve(state.consentSummary),
      },
    });

    const res = await runCortexEvaluation({ state, adapter: rogueAdapter, toolGateway: gateway });
    expect(res.finalDecision).toBe('BLOCK');
  });

  it('fails closed to BLOCK on invalid agent output or forged citations, and escalates on budget/timeout', async () => {
    const baseState = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: REQ_A,
      request: { model: 'synthetic-model-v1', messages: [{ role: 'user', content: 'Review' }] },
      dataPrincipalRef: null,
      inspections: [makeInspection({ obfuscationDetected: false })],
      decision: makeDecision('ALLOW_REDACTED', ['VAJRA-P2-REDACT-HIGH-001']),
    });
    const makeGateway = () =>
      createCortexToolGateway({
        tenantId: TENANT_A,
        jurisdiction: 'IN',
        dataPrincipalRef: null,
        registeredPurpose: null,
        policyVersion: baseState.policyVersion,
        activeRuleIds: baseState.baseRuleIds,
        maxToolCalls: 4,
        handlers: {
          searchLexicon: () => Promise.resolve([SAMPLE_PASSAGE]),
          lookupConsent: () => Promise.resolve(baseState.consentSummary),
        },
      });

    // 1. Persistent invalid agent output -> escalates to REQUIRE_HUMAN_APPROVAL (Task 6).
    const badOutputAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runRiskAssessor: () =>
        Promise.resolve({ tokensUsed: 20, output: { recommendedDecision: 'ALLOW_BYPASS' } }),
    };
    const rBad = await runCortexEvaluation({
      state: baseState,
      adapter: badOutputAdapter,
      toolGateway: makeGateway(),
    });
    expect(rBad.failedClosed).toBe(true);
    expect(rBad.failureReason).toBe('invalid_agent_output');
    expect(rBad.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');

    // 2. Forged citation hash -> BLOCK.
    const forgedCiteAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runPolicyAnalyst: () =>
        Promise.resolve({
          tokensUsed: 20,
          output: {
            agentId: 'policy_analyst',
            citations: [
              {
                chunkId: CHUNK_A,
                versionId: VER_A,
                sourceHash: '0'.repeat(64),
                quote: 'Obfuscated personal identifiers',
              },
            ],
            applicableRuleTags: ['forged'],
            summaryCode: 'forged',
            confidence: 0.9,
          },
        }),
    };
    const rForge = await runCortexEvaluation({
      state: baseState,
      adapter: forgedCiteAdapter,
      toolGateway: makeGateway(),
    });
    expect(rForge.failedClosed).toBe(true);
    expect(rForge.failureReason).toBe('forged_citation');
    expect(rForge.finalDecision).toBe('BLOCK');

    // 3. Token budget exceeded -> escalates to >= REQUIRE_HUMAN_APPROVAL.
    const expensiveAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runClassifier: () =>
        Promise.resolve({
          tokensUsed: 500,
          output: {
            agentId: 'classifier',
            taskCategory: 'general_query',
            inferredPurposeFit: 'unspecified',
            sensitivityLevel: 'high',
            confidence: 0.8,
            rationaleCodes: ['expensive'],
          },
        }),
    };
    const rBudget = await runCortexEvaluation({
      state: baseState,
      adapter: expensiveAdapter,
      toolGateway: makeGateway(),
      budget: { maxSteps: 8, maxToolCalls: 6, maxTokens: 100, maxWallClockMs: 5000, maxRetries: 0 },
    });
    expect(rBudget.failedClosed).toBe(true);
    expect(rBudget.failureReason).toBe('budget_exceeded');
    expect(rBudget.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');

    // 4. Timeout -> escalates to >= REQUIRE_HUMAN_APPROVAL.
    const slowAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runClassifier: () =>
        new Promise((resolve) => {
          setTimeout(() => {
            resolve({
              tokensUsed: 5,
              output: {
                agentId: 'classifier',
                taskCategory: 'general_query',
                inferredPurposeFit: 'unspecified',
                sensitivityLevel: 'low',
                confidence: 0.5,
                rationaleCodes: ['slow'],
              },
            });
          }, 200);
        }),
    };
    const rTimeout = await runCortexEvaluation({
      state: baseState,
      adapter: slowAdapter,
      toolGateway: makeGateway(),
      budget: { maxSteps: 8, maxToolCalls: 6, maxTokens: 4096, maxWallClockMs: 50, maxRetries: 0 },
    });
    expect(rTimeout.failedClosed).toBe(true);
    expect(rTimeout.failureReason).toBe('timeout');
    expect(rTimeout.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});
