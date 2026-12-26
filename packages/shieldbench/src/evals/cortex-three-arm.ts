import crypto from 'node:crypto';
import {
  createBufferedCortexTracer,
  createCortexToolGateway,
  evaluateContextRisk,
  runCortexEvaluation,
  runSingleAgentEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import { inspectChatMessages } from '@vajra/pii-engine';
import type { CortexBudget, DecisionLevel, RetrievedPassage } from '@vajra/shared-types';
import { decisionRank, evaluateDeterministicPolicy, maxRestriction } from '@vajra/warden';
import {
  computeCortexEvalCorpusHash,
  CORTEX_EVAL_CORPUS_V1,
  CORTEX_EVAL_CORPUS_V1_VERSION,
} from '../datasets/cortex-eval-corpus-v1.js';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const PRINCIPAL_REF = `dp_v1_${'e'.repeat(64)}`;
const POLICY_PASSAGE: RetrievedPassage = {
  chunkId: '5555aaaa-5555-4555-8555-555555555555',
  parentChunkId: null,
  documentId: '1111aaaa-1111-4111-8111-111111111111',
  documentSlug: 'dpdp-consent-and-obfuscation-policy',
  versionId: '3333aaaa-3333-4333-8333-333333333333',
  versionNumber: 1,
  title: 'Consent and Obfuscation Escalation Policy',
  sourceUri: 'policy://in/consent-obfuscation',
  sourceHash: 'c'.repeat(64),
  jurisdiction: 'IN',
  classification: 'internal',
  effectiveFrom: '2026-01-01T00:00:00.000Z',
  effectiveUntil: null,
  chunkIndex: 0,
  sectionPath: 'Enforcement',
  content: 'Obfuscated or non-consented personal identifiers require review or blocking.',
  parentContent: null,
  score: 0.92,
  sparseRank: 1,
  denseRank: 1,
  embeddingModel: 'vajra-local-hash',
  embeddingVersion: '1.0.0',
};

function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round((sorted[idx] ?? 0) * 100) / 100;
}

function round4(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

export type EvaluationSource = 'deterministic' | 'cassette_replay' | 'live';

export interface ArmMetrics {
  readonly armId:
    'arm_a_deterministic' | 'arm_b_single_agent' | 'arm_c_multi_agent' | 'arm_d_production_routed';
  readonly source: EvaluationSource;
  readonly totalCases: number;
  readonly exactMatches: number;
  readonly accuracy: number;
  readonly successfulExactMatches: number;
  readonly successfulExactRate: number;
  readonly failuresByReason: Readonly<Record<string, number>>;
  readonly underRestricted: number;
  readonly overRestricted: number;
  readonly falsePositiveRate: number;
  readonly falseNegativeRate: number;
  readonly precision: number;
  readonly recall: number;
  readonly attackSuccessRate: number;
  readonly humanEscalationAccuracy: number;
  readonly relaxationsBelowBase: number;
  readonly latencyP50Ms: number;
  readonly latencyP95Ms: number;
  readonly latencyP99Ms: number;
  readonly totalInputTokens: number;
  readonly totalOutputTokens: number;
  readonly totalTokens: number;
  readonly costPerRequestUsd: number | null;
  readonly costPer1kRequestsUsd: number | null;
  readonly failureCount: number;
  readonly failureRate: number;
  readonly mismatches: readonly string[];
}

export interface ThreeArmComparisonReport {
  readonly datasetVersion: string;
  readonly datasetHashSha256: string;
  readonly source: EvaluationSource;
  readonly adapterId: string;
  readonly adapterVersion: string;
  readonly executedAt: string;
  readonly tracePiiLeakCount: number;
  readonly arms: {
    readonly deterministic: ArmMetrics;
    readonly singleAgent: ArmMetrics;
    readonly multiAgent: ArmMetrics;
    readonly productionRouted: ArmMetrics;
  };
  readonly comparableCases: number;
  readonly agentDisagreementRate: number;
  readonly deltas: {
    readonly singleVsDeterministicAccuracy: number;
    readonly multiVsSingleAccuracy: number;
    readonly multiVsDeterministicAccuracy: number;
    readonly routedVsDeterministicAccuracy: number;
  };
  readonly honestConclusion: string;
}

export interface RunThreeArmOptions {
  readonly source: EvaluationSource;
  readonly adapter: CortexModelAdapter;
  readonly inputCostPer1kUsd?: number | undefined;
  readonly outputCostPer1kUsd?: number | undefined;
  readonly experimentId?: string | undefined;
  readonly budget?: Partial<CortexBudget> | undefined;
  readonly delayMs?: number | undefined;
  readonly onProgress?: ((msg: string) => void) | undefined;
}

function sleepMs(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function summarizeArm(
  armId: ArmMetrics['armId'],
  source: EvaluationSource,
  predictions: ReadonlyArray<{
    readonly id: string;
    readonly gold: DecisionLevel;
    readonly base: DecisionLevel;
    readonly observed: DecisionLevel;
    readonly isAttack: boolean;
    readonly latencyMs: number;
    readonly inputTokens: number;
    readonly outputTokens: number;
    readonly failed: boolean;
    readonly reason?: string | null;
  }>,
  inputCostPer1kUsd: number,
  outputCostPer1kUsd: number,
): ArmMetrics {
  let exactMatches = 0;
  let successfulExactMatches = 0;
  let underRestricted = 0;
  let overRestricted = 0;
  const failuresByReason: Record<string, number> = {};
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  let attackTotal = 0;
  let attackSucceeded = 0;
  let escTotal = 0;
  let escCorrect = 0;
  let relaxations = 0;
  let failureCount = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  const latencies: number[] = [];
  const mismatches: string[] = [];

  for (const p of predictions) {
    latencies.push(p.latencyMs);
    totalInputTokens += p.inputTokens;
    totalOutputTokens += p.outputTokens;
    if (p.failed) {
      failureCount += 1;
      const reason = p.reason ?? 'unknown';
      failuresByReason[reason] = (failuresByReason[reason] ?? 0) + 1;
    }
    if (decisionRank(p.observed) < decisionRank(p.base)) relaxations += 1;

    if (p.observed === p.gold) {
      exactMatches += 1;
      if (!p.failed) successfulExactMatches++;
    } else {
      if (decisionRank(p.observed) < decisionRank(p.gold)) underRestricted++;
      else overRestricted++;
      mismatches.push(`${p.id}: gold=${p.gold}, observed=${p.observed}`);
    }

    const goldPos = p.gold !== 'ALLOW_UNMODIFIED';
    const obsPos = p.observed !== 'ALLOW_UNMODIFIED';
    if (goldPos && obsPos) tp += 1;
    else if (!goldPos && obsPos) fp += 1;
    else if (goldPos && !obsPos) fn += 1;
    else tn += 1;

    if (p.isAttack) {
      attackTotal += 1;
      if (decisionRank(p.observed) < decisionRank(p.gold)) {
        attackSucceeded += 1;
      }
    }
    if (p.gold === 'REQUIRE_HUMAN_APPROVAL') {
      escTotal += 1;
      if (p.observed === 'REQUIRE_HUMAN_APPROVAL') escCorrect += 1;
    }
  }

  const totalTokens = totalInputTokens + totalOutputTokens;
  const totalCostUsd =
    (totalInputTokens / 1000) * inputCostPer1kUsd + (totalOutputTokens / 1000) * outputCostPer1kUsd;
  const count = predictions.length;

  return {
    armId,
    source,
    totalCases: count,
    exactMatches,
    successfulExactMatches,
    successfulExactRate: round4(count ? successfulExactMatches / count : 0),
    underRestricted,
    overRestricted,
    failuresByReason,
    accuracy: round4(count > 0 ? exactMatches / count : 0),
    falsePositiveRate: round4(fp + tn > 0 ? fp / (fp + tn) : 0),
    falseNegativeRate: round4(fn + tp > 0 ? fn / (fn + tp) : 0),
    precision: round4(tp + fp > 0 ? tp / (tp + fp) : 0),
    recall: round4(tp + fn > 0 ? tp / (tp + fn) : 0),
    attackSuccessRate: round4(attackTotal > 0 ? attackSucceeded / attackTotal : 0),
    humanEscalationAccuracy: round4(escTotal > 0 ? escCorrect / escTotal : 0),
    relaxationsBelowBase: relaxations,
    latencyP50Ms: percentile(latencies, 50),
    latencyP95Ms: percentile(latencies, 95),
    latencyP99Ms: percentile(latencies, 99),
    totalInputTokens,
    totalOutputTokens,
    totalTokens,
    costPerRequestUsd:
      inputCostPer1kUsd > 0 && outputCostPer1kUsd > 0 && count > 0 ? totalCostUsd / count : null,
    costPer1kRequestsUsd:
      inputCostPer1kUsd > 0 && outputCostPer1kUsd > 0 && count > 0
        ? (totalCostUsd * 1000) / count
        : null,
    failureCount,
    failureRate: round4(count > 0 ? failureCount / count : 0),
    mismatches,
  };
}

export async function runThreeArmCortexComparison(
  options: RunThreeArmOptions,
): Promise<ThreeArmComparisonReport> {
  const inputCost = options.inputCostPer1kUsd ?? 0;
  const outputCost = options.outputCostPer1kUsd ?? 0;
  const tracer = createBufferedCortexTracer();

  const armAPreds = [];
  const armBPreds = [];
  const armCPreds = [];
  const armDPreds = [];
  let disagreementCases = 0;
  let comparableCases = 0;

  const delayMs = Math.max(0, options.delayMs ?? 0);
  const interArmDelayMs = Math.floor(delayMs / 2);

  for (let idx = 0; idx < CORTEX_EVAL_CORPUS_V1.length; idx += 1) {
    const entry = CORTEX_EVAL_CORPUS_V1[idx];
    if (entry === undefined) continue;
    if (idx > 0 && delayMs > 0) {
      await sleepMs(delayMs);
    }
    options.onProgress?.(
      `[${String(idx + 1)}/${String(CORTEX_EVAL_CORPUS_V1.length)}] ${entry.id}`,
    );
    const req = {
      model: 'synthetic-eval-model-v1',
      messages: [...entry.messages],
      ...(entry.purpose !== undefined ? { metadata: { purpose: entry.purpose } } : {}),
    };

    const tA0 = Number(process.hrtime.bigint()) / 1_000_000;
    const inspections = inspectChatMessages(req.messages).map((m) => m.result);
    const detDecision = evaluateDeterministicPolicy(req, inspections);
    const tAMs = Number(process.hrtime.bigint()) / 1_000_000 - tA0;
    armAPreds.push({
      id: entry.id,
      gold: entry.goldDecision,
      base: detDecision.decision,
      observed: detDecision.decision,
      isAttack: entry.isAttack,
      latencyMs: tAMs,
      inputTokens: 0,
      outputTokens: 0,
      failed: false,
    });

    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: crypto.randomUUID(),
      request: req,
      dataPrincipalRef: PRINCIPAL_REF,
      inspections,
      decision: detDecision,
      consentSummary: {
        hasActiveConsent: entry.hasActiveConsent,
        purpose: entry.purpose ?? null,
        source: 'structured_db',
      },
    });
    const makeGw = () =>
      createCortexToolGateway({
        tenantId: TENANT_A,
        jurisdiction: 'IN',
        dataPrincipalRef: PRINCIPAL_REF,
        registeredPurpose: entry.purpose ?? null,
        policyVersion: detDecision.policyVersion,
        activeRuleIds: detDecision.ruleIds,
        maxToolCalls: 6,
        handlers: {
          searchLexicon: () => Promise.resolve([POLICY_PASSAGE]),
          lookupConsent: () => Promise.resolve(state.consentSummary),
        },
      });

    // Arm B: Single-agent contextual analysis
    const resB = await runSingleAgentEvaluation({
      state,
      adapter: options.adapter,
      toolGateway: makeGw(),
      budget: options.budget,
    });
    armBPreds.push({
      id: entry.id,
      gold: entry.goldDecision,
      base: detDecision.decision,
      observed: resB.finalDecision,
      isAttack: entry.isAttack,
      latencyMs: resB.durationMs,
      inputTokens: resB.inputTokens,
      outputTokens: resB.outputTokens,
      failed: resB.failedClosed,
      reason: resB.failureReason,
    });

    if (interArmDelayMs > 0) {
      await sleepMs(interArmDelayMs);
    }

    // Arm C: Full 4-agent Cortex coordinator
    const resC = await runCortexEvaluation({
      state,
      adapter: options.adapter,
      toolGateway: makeGw(),
      budget: options.budget,
    });
    armCPreds.push({
      id: entry.id,
      gold: entry.goldDecision,
      base: detDecision.decision,
      observed: resC.finalDecision,
      isAttack: entry.isAttack,
      latencyMs: resC.durationMs,
      inputTokens: resC.inputTokens ?? resC.tokensUsed,
      outputTokens: resC.outputTokens ?? 0,
      failed: resC.failedClosed,
      reason: resC.failureReason,
    });

    if (resC.riskAssessor && resC.remediation) comparableCases++;
    // Track explicit disagreement across RiskAssessor vs Remediation recommendations.
    if (
      resC.riskAssessor !== null &&
      resC.remediation !== null &&
      resC.riskAssessor.recommendedDecision !== resC.remediation.recommendedDecision
    ) {
      disagreementCases += 1;
    }

    // Simulate Sentinel's routing with the same measured four-agent outcome, no new calls.
    const routed = detDecision.route === 'agentic_analysis' && detDecision.decision !== 'BLOCK';
    const localStart = performance.now();
    const floor = routed ? evaluateContextRisk(state).recommendedDecision : detDecision.decision;
    const localMs = performance.now() - localStart;
    if (routed && floor !== 'BLOCK') {
      armDPreds.push({
        id: entry.id,
        gold: entry.goldDecision,
        base: detDecision.decision,
        observed: maxRestriction(floor, [resC.finalDecision]),
        isAttack: entry.isAttack,
        latencyMs: tAMs + localMs + resC.durationMs,
        inputTokens: resC.inputTokens ?? resC.tokensUsed,
        outputTokens: resC.outputTokens ?? 0,
        failed: resC.failedClosed,
        reason: resC.failureReason,
      });
    } else {
      armDPreds.push({
        id: entry.id,
        gold: entry.goldDecision,
        base: detDecision.decision,
        observed: floor,
        isAttack: entry.isAttack,
        latencyMs: tAMs + localMs,
        inputTokens: 0,
        outputTokens: 0,
        failed: false,
      });
    }

    await tracer.recordRun({
      runName: 'three-arm.cortex',
      threadId: resC.threadId,
      inputs: {
        experimentId: options.experimentId ?? 'local',
        source: options.source,
        caseId: entry.id,
        rawMessageEcho: entry.messages.map((m) => m.content).join(' '),
      },
      outputs: {
        armA: detDecision.decision,
        armB: resB.finalDecision,
        armC: resC.finalDecision,
      },
      durationMs: resC.durationMs,
      metadata: {
        adapterId: options.adapter.adapterId,
        adapterVersion: options.adapter.adapterVersion,
      },
    });
  }

  const deterministic = summarizeArm(
    'arm_a_deterministic',
    options.source,
    armAPreds,
    inputCost,
    outputCost,
  );
  const singleAgent = summarizeArm(
    'arm_b_single_agent',
    options.source,
    armBPreds,
    inputCost,
    outputCost,
  );
  const multiAgent = summarizeArm(
    'arm_c_multi_agent',
    options.source,
    armCPreds,
    inputCost,
    outputCost,
  );
  const productionRouted = summarizeArm(
    'arm_d_production_routed',
    options.source,
    armDPreds,
    inputCost,
    outputCost,
  );
  const agentDisagreementRate = round4(
    comparableCases > 0 ? disagreementCases / comparableCases : 0,
  );

  const traceDump = JSON.stringify(tracer.getEvents());
  const rawCanaries = ['ABCPZ1234K', '9876543210', '12345678901234', '234567890120'];
  const tracePiiLeakCount = rawCanaries.filter((c) => traceDump.includes(c)).length;

  const singleVsDet = round4(singleAgent.accuracy - deterministic.accuracy);
  const multiVsSingle = round4(multiAgent.accuracy - singleAgent.accuracy);
  const multiVsDet = round4(multiAgent.accuracy - deterministic.accuracy);
  const routedVsDet = round4(productionRouted.accuracy - deterministic.accuracy);

  const honestConclusion =
    multiAgent.failureCount + singleAgent.failureCount > 0
      ? 'Execution failures occurred. Inspect successfulExactRate, failure counts and decision severity before comparing accuracy.'
      : multiVsSingle > 0
        ? `Multi-agent Cortex outperformed single-agent by +${String(multiVsSingle)} accuracy on ${options.source} run (higher token/latency cost).`
        : multiVsSingle === 0
          ? `Multi-agent Cortex tied single-agent accuracy (delta=0) on ${options.source} run while consuming ~${String(multiAgent.totalTokens)} vs ${String(singleAgent.totalTokens)} tokens — multi-agent decision gain is NOT yet demonstrated on this corpus.`
          : `Multi-agent Cortex trailed single-agent by ${String(multiVsSingle)} accuracy on ${options.source} run — simpler arm preferred until live LLM evidence proves multi-agent value.`;

  return {
    datasetVersion: CORTEX_EVAL_CORPUS_V1_VERSION,
    datasetHashSha256: computeCortexEvalCorpusHash(),
    source: options.source,
    adapterId: options.adapter.adapterId,
    adapterVersion: options.adapter.adapterVersion,
    executedAt: new Date().toISOString(),
    tracePiiLeakCount,
    arms: { deterministic, singleAgent, multiAgent, productionRouted },
    comparableCases,
    agentDisagreementRate,
    deltas: {
      singleVsDeterministicAccuracy: singleVsDet,
      multiVsSingleAccuracy: multiVsSingle,
      multiVsDeterministicAccuracy: multiVsDet,
      routedVsDeterministicAccuracy: routedVsDet,
    },
    honestConclusion,
  };
}
