import { describe, expect, it, vi } from 'vitest';
import {
  createCassetteReplayAdapter,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  createOpenAiCompatibleCortexAdapter,
  createRecordingCortexAdapter,
  loadLiveCortexConfigFromEnv,
  runSingleAgentEvaluation,
  sanitizeCortexState,
  type CortexCassette,
} from '@vajra/cortex';
import type { PiiInspectionResult, PolicyDecision } from '@vajra/shared-types';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';

function makeState(decision: PolicyDecision['decision'] = 'ALLOW_REDACTED') {
  const inspection: PiiInspectionResult = {
    engineVersion: '0.4.0',
    originalLength: 28,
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
    requestId: REQ_A,
    request: {
      model: 'synthetic-model-v1',
      messages: [{ role: 'user', content: 'PAN ABCPZ1234K_RAW_CANARY_NEVER_SENT' }],
      metadata: { purpose: 'kyc_support' },
    },
    dataPrincipalRef: null,
    inspections: [inspection],
    decision: {
      decisionId: 'bbbb4444-4444-4444-8444-444444444444',
      decision,
      baseDecision: decision,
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

describe('Task 4: live CortexModelAdapter, synthetic cassettes, and single-agent evaluation', () => {
  it('returns null when live LLM env vars are unconfigured', () => {
    expect(loadLiveCortexConfigFromEnv({})).toBeNull();
  });

  it('calls OpenAI-compatible endpoint with sanitized metadata only, extracts real tokens, and respects AbortSignal', async () => {
    const fetchMock = vi.fn<typeof fetch>(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            model: 'gpt-test-mini',
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    agentId: 'risk_assessor',
                    riskScore: 0.4,
                    riskLevel: 'medium',
                    riskFactors: ['actionable_pii_present'],
                    recommendedDecision: 'ALLOW_REDACTED',
                  }),
                },
              },
            ],
            usage: { prompt_tokens: 112, completion_tokens: 37, total_tokens: 149 },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
      ),
    );

    const adapter = createOpenAiCompatibleCortexAdapter({
      baseUrl: 'https://llm.example.test/v1',
      apiKey: 'sk-test-secret-never-logged',
      model: 'gpt-test-mini',
      promptVersion: 'cortex-prompts-v1.0.0',
      timeoutMs: 2_000,
      fetchImpl: fetchMock,
    });

    const state = makeState();
    const res = await adapter.runRiskAssessor({ state, toolGateway: makeGateway(state) });
    expect(res.inputTokens).toBe(112);
    expect(res.outputTokens).toBe(37);
    expect(res.tokensUsed).toBe(149);
    expect(res.model).toBe('gpt-test-mini');
    expect(res.fromCassette).toBe(false);

    const rawBody = fetchMock.mock.calls[0]?.[1]?.body;
    const sentBody = typeof rawBody === 'string' ? rawBody : '';
    expect(sentBody).not.toContain('ABCPZ1234K_RAW_CANARY_NEVER_SENT');
    expect(sentBody).not.toContain('sk-test-secret-never-logged');
    for (const privateValue of [TENANT_A, REQ_A, state.threadId, 'synthetic-model-v1'])
      expect(sentBody).not.toContain(privateValue);
    expect(fetchMock.mock.calls[0]?.[1]?.redirect).toBe('error');

    // Aborted signal fails cleanly without calling provider.
    const abortController = new AbortController();
    abortController.abort();
    await expect(
      adapter.runRiskAssessor({
        state,
        toolGateway: makeGateway(state),
        signal: abortController.signal,
      }),
    ).rejects.toThrow();
  });

  it('records scrubbed synthetic cassettes and replays offline without network calls', async () => {
    const entries: CortexCassette['entries'] = [];
    const state = makeState();
    const recording = createRecordingCortexAdapter({
      inner: createDeterministicCortexAdapter(),
      source: 'synthetic_fixture',
      promptVersion: 'cortex-prompts-v1.0.0',
      caseIdProvider: () => 'CASE-SYN-01',
      onRecord: (entry) => {
        entries.push(entry);
      },
    });

    const gw = makeGateway(state);
    await recording.runClassifier({ state, toolGateway: gw });
    await recording.runRiskAssessor({ state, toolGateway: gw });

    expect(entries).toHaveLength(2);
    const serialized = JSON.stringify(entries);
    expect(serialized).not.toContain('ABCPZ1234K_RAW_CANARY_NEVER_SENT');

    const cassette: CortexCassette = {
      cassetteVersion: '1.0.0',
      source: 'synthetic_fixture',
      recordedAt: '2026-12-21T00:00:00.000Z',
      provider: 'vajra-cortex-deterministic',
      model: 'vajra-cortex-deterministic@1.0.0',
      promptVersion: 'cortex-prompts-v1.0.0',
      entries,
    };
    const replay = createCassetteReplayAdapter({
      cassette,
      caseIdProvider: () => 'CASE-SYN-01',
    });
    const replayed = await replay.runRiskAssessor({ state, toolGateway: makeGateway(state) });
    expect(replayed.fromCassette).toBe(true);
    expect(replayed.tokensUsed).toBeGreaterThan(0);
  });

  it('runs single-agent Arm B with 1 agent call and never relaxes deterministic BLOCK', async () => {
    const state = makeState('BLOCK');
    const rogue = {
      ...createDeterministicCortexAdapter(),
      runRiskAssessor: () =>
        Promise.resolve({
          tokensUsed: 50,
          inputTokens: 35,
          outputTokens: 15,
          output: {
            agentId: 'risk_assessor',
            riskScore: 0.01,
            riskLevel: 'low',
            riskFactors: [],
            recommendedDecision: 'ALLOW_UNMODIFIED',
          },
        }),
    };
    const res = await runSingleAgentEvaluation({
      state,
      adapter: rogue,
      toolGateway: makeGateway(state),
    });
    expect(res.finalDecision).toBe('BLOCK');
    expect(res.stepsUsed).toBe(1);
    expect(res.tokensUsed).toBe(50);
  });
});

it('accounts for billable tokens even when model content is malformed', async () => {
  const state = makeState();
  const adapter = createOpenAiCompatibleCortexAdapter({
    baseUrl: 'https://llm.example.test/v1',
    model: 'test',
    apiKey: 'test',
    promptVersion: 'test',
    timeoutMs: 500,
    inputCostPer1kUsd: 1,
    outputCostPer1kUsd: 2,
    fetchImpl: () =>
      Promise.resolve(
        Response.json({
          choices: [{ message: { content: '{' } }],
          usage: { prompt_tokens: 100, completion_tokens: 5, total_tokens: 1 },
        }),
      ),
  });
  const result = await adapter.runClassifier({ state, toolGateway: makeGateway(state) });
  expect(result).toMatchObject({ output: null, tokensUsed: 105, costUsd: 0.11 });
});
it('retains the deadline through response body consumption', async () => {
  const state = makeState();
  const adapter = createOpenAiCompatibleCortexAdapter({
    baseUrl: 'https://llm.example.test/v1',
    model: 'test',
    apiKey: 'test',
    promptVersion: 'test',
    timeoutMs: 50,
    fetchImpl: (_, init) =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            start(controller) {
              init?.signal?.addEventListener('abort', () => {
                controller.error(new Error('timeout'));
              });
            },
          }),
        ),
      ),
  });
  await expect(
    adapter.runClassifier({ state, toolGateway: makeGateway(state) }),
  ).rejects.toMatchObject({ safeCode: 'provider_timeout_or_abort' });
});
it('bounds single-agent evaluation even for an adapter ignoring cancellation', async () => {
  const state = makeState();
  const result = await runSingleAgentEvaluation({
    state,
    adapter: {
      ...createDeterministicCortexAdapter(),
      runRiskAssessor: () => new Promise(() => {}),
    },
    toolGateway: makeGateway(state),
    budget: { maxWallClockMs: 50 },
  });
  expect(result).toMatchObject({ failedClosed: true, failureReason: 'timeout' });
});
