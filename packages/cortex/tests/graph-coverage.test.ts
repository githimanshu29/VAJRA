import crypto from 'node:crypto';
import { Command, MemorySaver } from '@langchain/langgraph';
import { describe, expect, it } from 'vitest';
import {
  CortexAdapterError,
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

function makeState(decision: PolicyDecision['decision'] = 'ALLOW_REDACTED') {
  const inspection: PiiInspectionResult = {
    engineVersion: '0.5.0',
    originalLength: 20,
    obfuscationDetected: decision === 'REQUIRE_HUMAN_APPROVAL',
    findings: [
      {
        entityType: 'IN_PAN',
        start: 0,
        end: 10,
        confidence: 0.95,
        confidenceTier: 'confirmed',
        detectorId: 'vajra.regex.in_pan',
        detectorVersion: '0.5.0',
        validationStatus: 'valid',
        sensitivity: 'high',
        viewId: 'raw',
      },
    ],
  };
  return sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: REQ_A,
    request: {
      model: 'synthetic-model',
      messages: [{ role: 'user', content: 'Synthetic request' }],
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
      ruleIds: ['VAJRA-P2-REDACT-HIGH-001'],
      reasonCode: 'sensitive_pii_requires_redaction',
      evaluatedAt: '2026-12-22T00:00:00.000Z',
    },
    consentSummary: { hasActiveConsent: true, purpose: 'kyc_support', source: 'structured_db' },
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
      searchLexicon: () => Promise.resolve([]),
      lookupConsent: () => Promise.resolve(state.consentSummary),
    },
  });
}

describe('Cortex LangGraph failure, budget, and resume branch coverage', () => {
  it('fails closed immediately in prepare when maxSteps < 3', async () => {
    const state = makeState('ALLOW_REDACTED');
    const graph = createCortexGraph({
      adapter: createDeterministicCortexAdapter(),
      toolGatewayFactory: () => makeGateway(state),
      checkpointer: new MemorySaver(),
      budget: { maxSteps: 2 },
    });
    const out = await invokeCortexGraph({ graph, state });
    expect(out.interrupted).toBe(false);
    expect(out.result.failedClosed).toBe(true);
    expect(out.result.failureReason).toBe('budget_exceeded');
    expect(out.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(out.result.stepsUsed).toBe(0);
  });

  it('fails closed in join on classifier, policyAnalyst, and riskAssessor adapter errors & timeouts', async () => {
    const state = makeState('ALLOW_REDACTED');
    const base = createDeterministicCortexAdapter();

    const classifierErr: CortexModelAdapter = {
      ...base,
      runClassifier: () => Promise.reject(new Error('classifier_down')),
    };
    const r1 = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: classifierErr,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxRetries: 0 },
      }),
      state,
    });
    expect(r1.result.failedClosed).toBe(true);
    expect(r1.result.failureReason).toBe('adapter_error');
    expect(r1.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');

    const policyErr: CortexModelAdapter = {
      ...base,
      runPolicyAnalyst: () => Promise.reject(new Error('policy_down')),
    };
    const r2 = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: policyErr,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxRetries: 0 },
      }),
      state,
    });
    expect(r2.result.failedClosed).toBe(true);
    expect(r2.result.failureReason).toBe('adapter_error');

    const riskInvalid: CortexModelAdapter = {
      ...base,
      runRiskAssessor: () => Promise.resolve({ tokensUsed: 12, output: { bad: true } }),
    };
    const r3 = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: riskInvalid,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxRetries: 0 },
      }),
      state,
    });
    expect(r3.result.failedClosed).toBe(true);
    expect(r3.result.failureReason).toBe('invalid_agent_output');
    expect(r3.result.rejectedInvalidRecommendations).toBeGreaterThanOrEqual(1);

    const slowRisk: CortexModelAdapter = {
      ...base,
      runRiskAssessor: () =>
        new Promise((resolve) => {
          setTimeout(() => {
            resolve({ tokensUsed: 5, output: { bad: true } });
          }, 250);
        }),
    };
    const r4 = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: slowRisk,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxWallClockMs: 50, maxRetries: 0 },
      }),
      state,
    });
    expect(r4.result.failedClosed).toBe(true);
    expect(r4.result.failureReason).toBe('timeout');
  });

  it('fails closed on join token budget exhaustion, remediation step budget (maxSteps=3), and remediation errors', async () => {
    const state = makeState('ALLOW_REDACTED');
    const base = createDeterministicCortexAdapter();

    // Token budget exceeded inside join.
    const highTokenAdapter: CortexModelAdapter = {
      ...base,
      runClassifier: async (inp) => ({
        ...(await base.runClassifier(inp)),
        tokensUsed: 500,
      }),
    };
    const rTok = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: highTokenAdapter,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxTokens: 100, maxRetries: 0 },
      }),
      state,
    });
    expect(rTok.result.failedClosed).toBe(true);
    expect(rTok.result.failureReason).toBe('budget_exceeded');
    expect(rTok.result.stepsUsed).toBe(3);
    expect(rTok.result.remediation).toBeNull();

    // maxSteps=3 fails after 3 parallel fan-out nodes before remediation.
    const rSteps = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: base,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxSteps: 3, maxRetries: 0 },
      }),
      state,
    });
    expect(rSteps.result.failedClosed).toBe(true);
    expect(rSteps.result.failureReason).toBe('budget_exceeded');
    expect(rSteps.result.stepsUsed).toBe(3);
    expect(rSteps.result.remediation).toBeNull();

    // Remediation error fails closed.
    const remErr: CortexModelAdapter = {
      ...base,
      runRemediation: () => Promise.reject(new Error('rem_boom')),
    };
    const rRem = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: remErr,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxRetries: 0 },
      }),
      state,
    });
    expect(rRem.result.failedClosed).toBe(true);
    expect(rRem.result.failureReason).toBe('adapter_error');
  });

  it('fails closed in validate_and_warden on token overflow and handles invalid/rejected human resume', async () => {
    const state = makeState('ALLOW_REDACTED');
    const base = createDeterministicCortexAdapter();

    // Remediation pushes token count over budget inside validate_and_warden.
    const remOverflow: CortexModelAdapter = {
      ...base,
      runRemediation: async (inp) => ({
        ...(await base.runRemediation(inp)),
        tokensUsed: 9999,
      }),
    };
    const rOver = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: remOverflow,
        toolGatewayFactory: () => makeGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxTokens: 500, maxRetries: 0 },
      }),
      state,
    });
    expect(rOver.result.failedClosed).toBe(true);
    expect(rOver.result.failureReason).toBe('budget_exceeded');

    // Rejected human resume preserves outcome.
    const reviewState = makeState('REQUIRE_HUMAN_APPROVAL');
    const gRej = createCortexGraph({
      adapter: base,
      toolGatewayFactory: () => makeGateway(reviewState),
      checkpointer: new MemorySaver(),
    });
    const initRej = await invokeCortexGraph({ graph: gRej, state: reviewState });
    expect(initRej.interrupted).toBe(true);
    expect(initRej.interruptPayload?.ruleIds).toEqual(['VAJRA-P2-REDACT-HIGH-001']);
    expect(initRej.interruptPayload?.entityCategories).toEqual(['IN_PAN']);
    expect(initRej.result.durationMs).toBeGreaterThanOrEqual(0);
    expect(initRej.result.durationMs).toBeLessThan(10_000);
    const doneRej = await resumeCortexGraphInterrupt({
      graph: gRej,
      threadId: reviewState.threadId,
      resume: { outcome: 'rejected', note: 'policy_denied' },
    });
    expect(doneRej.humanReviewOutcome).toBe('rejected');
    expect(doneRej.result.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('preserves nodeError priority, verified citations, toolAudit entries, monotonic tightening, and rejects invalid raw resumes', async () => {
    const state = makeState('ALLOW_UNMODIFIED');
    const base = createDeterministicCortexAdapter();
    const passage: RetrievedPassage = {
      chunkId: '55555555-5555-4555-8555-555555555555',
      parentChunkId: null,
      documentId: '66666666-6666-4666-8666-666666666666',
      documentSlug: 'dpdp-policy-guide',
      versionId: '77777777-7777-4777-8777-777777777777',
      versionNumber: 1,
      title: 'DPDP Policy Guide',
      sourceUri: 'policy://dpdp/guide',
      sourceHash: 'a'.repeat(64),
      jurisdiction: 'IN',
      classification: 'internal',
      effectiveFrom: '2026-01-01T00:00:00.000Z',
      effectiveUntil: null,
      chunkIndex: 0,
      sectionPath: '1.1',
      content: 'Sensitive identifiers require redaction before external processing.',
      parentContent: null,
      score: 0.92,
      sparseRank: 1,
      denseRank: 1,
      embeddingModel: 'local-hash-v1',
      embeddingVersion: 'v1',
    };
    const makePassageGateway = (s: ReturnType<typeof makeState>) =>
      createCortexToolGateway({
        tenantId: s.tenantId,
        jurisdiction: s.jurisdiction,
        dataPrincipalRef: s.dataPrincipalRef,
        registeredPurpose: s.registeredPurpose,
        policyVersion: s.policyVersion,
        activeRuleIds: s.baseRuleIds,
        maxToolCalls: 6,
        handlers: {
          searchLexicon: () => Promise.resolve([passage]),
          lookupConsent: () => Promise.resolve(s.consentSummary),
        },
      });

    // 1. security_boundary_violation takes precedence over adapter_error and forged_citation.
    const boundaryWins: CortexModelAdapter = {
      ...base,
      runClassifier: () =>
        Promise.reject(
          new CortexAdapterError(
            'security_boundary',
            'cross_tenant',
            'Cross-tenant access denied.',
            false,
          ),
        ),
      runPolicyAnalyst: () =>
        Promise.reject(
          new CortexAdapterError('security_boundary', 'bad_cite', 'Invalid boundary.', false),
        ),
      runRiskAssessor: () => Promise.reject(new Error('other_err')),
    };
    const rBound = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: boundaryWins,
        toolGatewayFactory: () => makePassageGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxRetries: 0 },
      }),
      state,
    });
    expect(rBound.result.failedClosed).toBe(true);
    expect(rBound.result.failureReason).toBe('security_boundary_violation');
    expect(rBound.result.finalDecision).toBe('BLOCK');

    // 2. timeout takes precedence over invalid_agent_output and adapter_error;
    //    and forged citation returned by policyAnalyst fails closed to BLOCK inside join.
    const timeoutWins: CortexModelAdapter = {
      ...base,
      runClassifier: () =>
        new Promise((resolve) => {
          setTimeout(() => {
            resolve({ tokensUsed: 1, output: { bad: true } });
          }, 250);
        }),
      runPolicyAnalyst: () => Promise.resolve({ tokensUsed: 1, output: { bad: true } }),
      runRiskAssessor: () => Promise.reject(new Error('other_err')),
    };
    const rTimeoutWins = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: timeoutWins,
        toolGatewayFactory: () => makePassageGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxWallClockMs: 50, maxRetries: 0 },
      }),
      state,
    });
    expect(rTimeoutWins.result.failedClosed).toBe(true);
    expect(rTimeoutWins.result.failureReason).toBe('timeout');

    const forgedCitationAdapter: CortexModelAdapter = {
      ...base,
      runPolicyAnalyst: async (inp) => {
        const out = await base.runPolicyAnalyst(inp);
        const orig = out.output as Record<string, unknown>;
        return {
          ...out,
          output: {
            ...orig,
            citations: [
              {
                chunkId: '99999999-9999-4999-8999-999999999999',
                versionId: '88888888-8888-4888-8888-888888888888',
                sourceHash: 'f'.repeat(64),
                quote: 'fabricated quote not in retrieved passages',
              },
            ],
          },
        };
      },
    };
    const rForged = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: forgedCitationAdapter,
        toolGatewayFactory: () => makePassageGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxRetries: 0 },
      }),
      state,
    });
    expect(rForged.result.failedClosed).toBe(true);
    expect(rForged.result.failureReason).toBe('forged_citation');
    expect(rForged.result.finalDecision).toBe('BLOCK');
    expect(rForged.result.rejectedInvalidRecommendations).toBeGreaterThanOrEqual(1);

    // 3. Tool audits across nodes + verified citation + monotonic tightening in validate_and_warden.
    const auditingAdapter: CortexModelAdapter = {
      ...base,
      runClassifier: async (inp) => {
        await inp.toolGateway.invoke('classifier', 'policy_catalog', {});
        return base.runClassifier(inp);
      },
      runPolicyAnalyst: async (inp) => {
        await inp.toolGateway.invoke('policy_analyst', 'lexicon_search', {
          query: 'pan redaction',
        });
        const out = await base.runPolicyAnalyst(inp);
        const orig = out.output as Record<string, unknown>;
        return {
          ...out,
          output: {
            ...orig,
            citations: [
              {
                chunkId: passage.chunkId,
                versionId: passage.versionId,
                sourceHash: passage.sourceHash,
                quote: 'Sensitive identifiers require redaction',
              },
            ],
          },
        };
      },
      runRiskAssessor: async (inp) => {
        await inp.toolGateway.invoke('risk_assessor', 'consent_lookup', {
          purpose: 'kyc_support',
        });
        return base.runRiskAssessor(inp);
      },
      runRemediation: async (inp) => {
        await inp.toolGateway.invoke('remediation', 'policy_catalog', {});
        const out = await base.runRemediation(inp);
        const orig = out.output as Record<string, unknown>;
        return {
          ...out,
          output: {
            ...orig,
            recommendedDecision: 'BLOCK',
          },
        };
      },
    };
    const rAudit = await invokeCortexGraph({
      graph: createCortexGraph({
        adapter: auditingAdapter,
        toolGatewayFactory: () => makePassageGateway(state),
        checkpointer: new MemorySaver(),
        budget: { maxSteps: 4, maxRetries: 0 },
      }),
      state,
    });
    expect(rAudit.result.failedClosed).toBe(false);
    expect(rAudit.result.finalDecision).toBe('BLOCK');
    expect(rAudit.result.verifiedCitationCount).toBe(1);
    expect(rAudit.result.toolAudit.length).toBeGreaterThanOrEqual(4);
    expect(rAudit.result.toolCallsUsed).toBeGreaterThanOrEqual(4);

    // 4. Direct invalid resume into LangGraph interrupt node fails closed to BLOCK.
    const reviewState = makeState('REQUIRE_HUMAN_APPROVAL');
    const gInv = createCortexGraph({
      adapter: base,
      toolGatewayFactory: () => makePassageGateway(reviewState),
      checkpointer: new MemorySaver(),
    });
    const paused = await invokeCortexGraph({ graph: gInv, state: reviewState });
    expect(paused.interrupted).toBe(true);
    await gInv.compiled.invoke(new Command({ resume: { outcome: 'bypass_all' } }), {
      configurable: { thread_id: reviewState.threadId },
    });
    const snap = await gInv.compiled.getState({
      configurable: { thread_id: reviewState.threadId },
    });
    expect(snap.values.humanReviewOutcome).toBe('rejected');
    expect(snap.values.finalDecision).toBe('BLOCK');
    expect(snap.values.failedClosed).toBe(true);
  });
});
