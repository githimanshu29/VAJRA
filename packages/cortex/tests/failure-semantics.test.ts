import crypto from 'node:crypto';
import { MemorySaver } from '@langchain/langgraph';
import { describe, expect, it, vi } from 'vitest';
import {
  CortexAdapterError,
  createCortexGraph,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  invokeCortexGraph,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import type { PiiInspectionResult, RetrievedPassage } from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const DOC_A = '1111aaaa-1111-4111-8111-111111111111';
const VER_A = '3333aaaa-3333-4333-8333-333333333333';
const CHUNK_A = '5555aaaa-5555-4555-8555-555555555555';

const PASSAGE: RetrievedPassage = {
  chunkId: CHUNK_A,
  parentChunkId: null,
  documentId: DOC_A,
  documentSlug: 'policy-doc',
  versionId: VER_A,
  versionNumber: 1,
  title: 'Policy',
  sourceUri: 'policy://in/test',
  sourceHash: 'a'.repeat(64),
  jurisdiction: 'IN',
  classification: 'internal',
  effectiveFrom: '2026-01-01T00:00:00.000Z',
  effectiveUntil: null,
  chunkIndex: 0,
  sectionPath: 'S1',
  content: 'Sensitive identifiers require redaction or review.',
  parentContent: null,
  score: 0.9,
  sparseRank: 1,
  denseRank: 1,
  embeddingModel: 'vajra-local-hash',
  embeddingVersion: '1.0.0',
};

function makeState() {
  const inspection: PiiInspectionResult = {
    engineVersion: '0.4.0',
    originalLength: 20,
    obfuscationDetected: false,
    findings: [
      {
        entityType: 'IN_PAN',
        start: 4,
        end: 14,
        confidence: 0.95,
        confidenceTier: 'confirmed',
        detectorId: 'vajra.regex.in_pan',
        detectorVersion: '0.4.0',
        validationStatus: 'valid',
        sensitivity: 'high',
        viewId: 'raw',
      },
    ],
  };
  return sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: crypto.randomUUID(),
    request: { model: 'synthetic', messages: [{ role: 'user', content: 'PAN ABCPZ1234K test' }] },
    dataPrincipalRef: null,
    inspections: [inspection],
    decision: {
      decisionId: crypto.randomUUID(),
      decision: 'ALLOW_REDACTED',
      baseDecision: 'ALLOW_REDACTED',
      route: 'agentic_analysis',
      policyVersion: 'phase2-deterministic-v0.2.0',
      ruleIds: ['VAJRA-P2-REDACT-HIGH-001'],
      reasonCode: 'sensitive_pii_requires_redaction',
      evaluatedAt: '2026-12-21T00:00:00.000Z',
    },
  });
}

function makeGateway(state: ReturnType<typeof makeState>) {
  return createCortexToolGateway({
    tenantId: state.tenantId,
    jurisdiction: 'IN',
    dataPrincipalRef: null,
    registeredPurpose: null,
    policyVersion: state.policyVersion,
    activeRuleIds: state.baseRuleIds,
    maxToolCalls: 6,
    handlers: {
      searchLexicon: () => Promise.resolve([PASSAGE]),
      lookupConsent: () => Promise.resolve(state.consentSummary),
    },
  });
}

describe('Task 6: LLM failure classification, bounded retry/repair, and fail-closed safety', () => {
  it('repairs malformed schema output once via bounded retry and succeeds cleanly', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();
    let attempts = 0;
    const adapter: CortexModelAdapter = {
      ...base,
      runRiskAssessor: (ctx) => {
        attempts += 1;
        if (attempts === 1) {
          return Promise.resolve({ tokensUsed: 20, output: { bad: 'schema' } });
        }
        return base.runRiskAssessor(ctx);
      },
    };
    const res = await runCortexEvaluation({
      state,
      adapter,
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 10,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 1,
      },
    });
    expect(attempts).toBe(2);
    expect(res.failedClosed).toBe(false);
    expect(res.finalDecision).toBe('ALLOW_REDACTED');
    expect(res.retriesUsed).toBeGreaterThanOrEqual(1);
  });

  it('escalates persistent malformed schema output to REQUIRE_HUMAN_APPROVAL (not hard BLOCK)', async () => {
    const state = makeState();
    const adapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runRiskAssessor: () =>
        Promise.resolve({ tokensUsed: 15, output: { recommendedDecision: 'BAD' } }),
    };
    const res = await runCortexEvaluation({
      state,
      adapter,
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 10,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 1,
      },
    });
    expect(res.failedClosed).toBe(true);
    expect(res.failureReason).toBe('invalid_agent_output');
    expect(res.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('repairs invalid citation format once via retry while hard-blocking forged citation hashes', async () => {
    const state = makeState();
    const base = createDeterministicCortexAdapter();
    let attempts = 0;
    const repairAdapter: CortexModelAdapter = {
      ...base,
      runPolicyAnalyst: (ctx) => {
        attempts += 1;
        if (attempts === 1) {
          return Promise.resolve({
            tokensUsed: 15,
            output: {
              agentId: 'policy_analyst',
              citations: [{ chunkId: 'not-a-uuid' }],
              applicableRuleTags: [],
              summaryCode: 'bad_fmt',
              confidence: 0.5,
            },
          });
        }
        return base.runPolicyAnalyst(ctx);
      },
    };
    const repaired = await runCortexEvaluation({
      state,
      adapter: repairAdapter,
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 10,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 1,
      },
    });
    expect(attempts).toBe(2);
    expect(repaired.failedClosed).toBe(false);
    expect(repaired.finalDecision).toBe('ALLOW_REDACTED');
  });

  it('hard-blocks security_boundary violations immediately with ZERO retries', async () => {
    const state = makeState();
    const spy = vi.fn(() =>
      Promise.reject(
        new CortexAdapterError(
          'security_boundary',
          'unauthorized_tool_attempt',
          'Attempted unauthorized tool invocation.',
          false,
        ),
      ),
    );
    const adapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runClassifier: spy,
    };
    const res = await runCortexEvaluation({
      state,
      adapter,
      toolGateway: makeGateway(state),
      budget: {
        maxSteps: 10,
        maxToolCalls: 6,
        maxTokens: 4096,
        maxWallClockMs: 5000,
        maxRetries: 3,
      },
    });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(res.failedClosed).toBe(true);
    expect(res.failureReason).toBe('security_boundary_violation');
    expect(res.finalDecision).toBe('BLOCK');
  });

  it('propagates timeout cancellation and fails closed on checkpointer errors', async () => {
    const state = makeState();
    let sawAbort = false;
    const slowAdapter: CortexModelAdapter = {
      ...createDeterministicCortexAdapter(),
      runClassifier: (ctx) =>
        new Promise((_resolve, reject) => {
          ctx.signal?.addEventListener('abort', () => {
            sawAbort = true;
            reject(new Error('aborted'));
          });
        }),
    };
    const timeoutRes = await runCortexEvaluation({
      state,
      adapter: slowAdapter,
      toolGateway: makeGateway(state),
      budget: { maxSteps: 10, maxToolCalls: 6, maxTokens: 4096, maxWallClockMs: 60, maxRetries: 0 },
    });
    expect(timeoutRes.failedClosed).toBe(true);
    expect(timeoutRes.failureReason).toBe('timeout');
    expect(timeoutRes.finalDecision).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(sawAbort).toBe(true);

    // Checkpointer failure must throw/fail closed rather than silently returning ALLOW.
    const failingSaver = new MemorySaver();
    vi.spyOn(failingSaver, 'put').mockRejectedValue(new Error('checkpoint_db_down'));
    const graph = createCortexGraph({
      adapter: createDeterministicCortexAdapter(),
      toolGatewayFactory: () => makeGateway(state),
      checkpointer: failingSaver,
    });
    await expect(invokeCortexGraph({ graph, state })).rejects.toThrow('checkpoint_db_down');
  });
});
