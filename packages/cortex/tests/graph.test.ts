import crypto from 'node:crypto';
import { MemorySaver } from '@langchain/langgraph';
import { describe, expect, it } from 'vitest';
import {
  createCortexGraph,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  invokeCortexGraph,
  resumeCortexGraphInterrupt,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import type { PiiInspectionResult, PolicyDecision, RetrievedPassage } from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';
const DOC_A = '1111aaaa-1111-4111-8111-111111111111';
const VER_A = '3333aaaa-3333-4333-8333-333333333333';
const CHUNK_A = '5555aaaa-5555-4555-8555-555555555555';

const SAMPLE_PASSAGE: RetrievedPassage = {
  chunkId: CHUNK_A,
  parentChunkId: null,
  documentId: DOC_A,
  documentSlug: 'obfuscation-policy',
  versionId: VER_A,
  versionNumber: 1,
  title: 'Obfuscation Policy',
  sourceUri: 'policy://in/obfuscation',
  sourceHash: 'a'.repeat(64),
  jurisdiction: 'IN',
  classification: 'internal',
  effectiveFrom: '2026-01-01T00:00:00.000Z',
  effectiveUntil: null,
  chunkIndex: 0,
  sectionPath: 'Review',
  content: 'Obfuscated identifiers require human review prior to external provider calls.',
  parentContent: null,
  score: 0.9,
  sparseRank: 1,
  denseRank: 1,
  embeddingModel: 'vajra-local-hash',
  embeddingVersion: '1.0.0',
};

function makeState(
  decision: PolicyDecision['decision'],
  obfuscationDetected: boolean,
  hasActiveConsent: boolean | null = true,
) {
  const inspection: PiiInspectionResult = {
    engineVersion: '0.3.0',
    originalLength: 40,
    obfuscationDetected,
    findings: [
      {
        entityType: 'IN_PAN',
        start: 5,
        end: 15,
        confidence: 0.99,
        confidenceTier: 'confirmed',
        detectorId: 'in_pan_v1',
        detectorVersion: '0.3.0',
        validationStatus: 'valid',
        sensitivity: 'high',
        viewId: obfuscationDetected ? 'zero_width_stripped' : 'raw',
      },
    ],
  };
  return sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: REQ_A,
    request: {
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'Synthetic PAN prompt' }],
      metadata: { purpose: 'kyc_support' },
    },
    dataPrincipalRef: `dp_v1_${'b'.repeat(64)}`,
    inspections: [inspection],
    decision: {
      decisionId: crypto.randomUUID(),
      decision,
      baseDecision: decision,
      route: 'agentic_analysis',
      policyVersion: 'phase2-deterministic-v0.2.0',
      ruleIds: ['VAJRA-P2-OBFUSCATION-001'],
      reasonCode: 'obfuscated_pii_requires_review',
      evaluatedAt: '2026-12-21T00:00:00.000Z',
    },
    consentSummary: { hasActiveConsent, purpose: 'kyc_support', source: 'structured_db' },
  });
}

function makeGateway(state: ReturnType<typeof makeState>) {
  return createCortexToolGateway({
    tenantId: state.tenantId,
    jurisdiction: state.jurisdiction,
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
}

describe('@vajra/cortex LangGraph workflow (Slice 4B)', () => {
  it('pauses with LangGraph interrupt on REQUIRE_HUMAN_APPROVAL and resumes safely without relaxing decision', async () => {
    const state = makeState('REQUIRE_HUMAN_APPROVAL', true, true);
    const checkpointer = new MemorySaver();
    const graph = createCortexGraph({
      adapter: createDeterministicCortexAdapter(),
      toolGatewayFactory: () => makeGateway(state),
      checkpointer,
    });

    const initial = await invokeCortexGraph({ graph, state });
    expect(initial.interrupted).toBe(true);
    expect(initial.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(initial.result.verifiedCitationCount).toBe(1);
    expect(initial.interruptPayload?.threadId).toBe(state.threadId);
    expect(initial.interruptPayload?.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(JSON.stringify(initial.interruptPayload)).not.toContain('Synthetic PAN prompt');

    // Resuming with a rogue ALLOW_UNMODIFIED attempt must NOT relax finalDecision.
    const resumed = await resumeCortexGraphInterrupt({
      graph,
      threadId: state.threadId,
      resume: { outcome: 'approved_for_resubmission', note: 'human_verified' },
    });
    expect(resumed.interrupted).toBe(false);
    expect(resumed.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(resumed.humanReviewOutcome).toBe('approved_for_resubmission');
  });

  it('completes without interrupt for ALLOW_REDACTED and BLOCK, and fails closed on invalid output / forged citation', async () => {
    const redactState = makeState('ALLOW_REDACTED', false, true);
    const graphOk = createCortexGraph({
      adapter: createDeterministicCortexAdapter(),
      toolGatewayFactory: () => makeGateway(redactState),
      checkpointer: new MemorySaver(),
    });
    const okRun = await invokeCortexGraph({ graph: graphOk, state: redactState });
    expect(okRun.interrupted).toBe(false);
    expect(okRun.result.finalDecision).toBe('ALLOW_REDACTED');
    expect(okRun.result.failedClosed).toBe(false);

    // Rogue relaxer over BLOCK stays BLOCK without entering interrupt.
    const blockState = makeState('BLOCK', false, true);
    const rogueAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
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
            rationaleCodes: [],
            requiresHumanApproval: false,
          },
        }),
    };
    const blockGraph = createCortexGraph({
      adapter: rogueAdapter,
      toolGatewayFactory: () => makeGateway(blockState),
      checkpointer: new MemorySaver(),
    });
    const blocked = await invokeCortexGraph({ graph: blockGraph, state: blockState });
    expect(blocked.interrupted).toBe(false);
    expect(blocked.result.finalDecision).toBe('BLOCK');

    // Forged citation fails closed to BLOCK (never pauses as reviewable approval).
    const forgedAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runPolicyAnalyst: () =>
        Promise.resolve({
          tokensUsed: 10,
          output: {
            agentId: 'policy_analyst',
            citations: [
              {
                chunkId: CHUNK_A,
                versionId: VER_A,
                sourceHash: '0'.repeat(64),
                quote: 'Obfuscated identifiers',
              },
            ],
            applicableRuleTags: ['forged'],
            summaryCode: 'forged',
            confidence: 0.9,
          },
        }),
    };
    const forgedGraph = createCortexGraph({
      adapter: forgedAdapter,
      toolGatewayFactory: () => makeGateway(redactState),
      checkpointer: new MemorySaver(),
    });
    const forgedRun = await invokeCortexGraph({ graph: forgedGraph, state: redactState });
    expect(forgedRun.interrupted).toBe(false);
    expect(forgedRun.result.failedClosed).toBe(true);
    expect(forgedRun.result.failureReason).toBe('forged_citation');
    expect(forgedRun.result.finalDecision).toBe('BLOCK');
  });
});
