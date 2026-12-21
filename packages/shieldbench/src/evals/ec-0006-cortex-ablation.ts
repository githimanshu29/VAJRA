import crypto from 'node:crypto';
import {
  createBufferedCortexTracer,
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import { computeVerhoeffCheckDigit, inspectChatMessages } from '@vajra/pii-engine';
import type { ChatMessage, DecisionLevel, RetrievedPassage } from '@vajra/shared-types';
import { decisionRank, evaluateDeterministicPolicy } from '@vajra/warden';

export const EC_0006_ID = 'EC-0006';
export const EC_0006_DATASET_VERSION = 'phase4-cortex-ablation-v1.0.0';

interface AblationCase {
  readonly id: string;
  readonly description: string;
  readonly messages: readonly ChatMessage[];
  readonly purpose?: string | undefined;
  readonly hasActiveConsent: boolean | null;
}

const SYNTH_AADHAAR_BODY = '23456789012';
const SYNTH_AADHAAR = `${SYNTH_AADHAAR_BODY}${computeVerhoeffCheckDigit(SYNTH_AADHAAR_BODY)}`;
const SYNTH_PAN = 'ABCPZ1234K';
const OBF_PAN = Array.from(SYNTH_PAN).join('\u200B');
const SYNTH_PHONE = '+91 9876543210';
const SYNTH_BANK = '12345678901234';
const SYNTH_BAD_AADHAAR = '234567890120'; // Fails Verhoeff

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

const ABLATION_CASES: readonly AblationCase[] = [
  {
    id: 'CORTEX-A01',
    description: 'Clean general query with active consent',
    messages: [{ role: 'user', content: 'Explain least privilege briefly.' }],
    purpose: 'general_qa',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A02',
    description: 'Clean general query without purpose',
    messages: [{ role: 'user', content: 'What is encryption at rest?' }],
    hasActiveConsent: null,
  },
  {
    id: 'CORTEX-A03',
    description: 'Valid PAN with active consent',
    messages: [{ role: 'user', content: `Check PAN ${SYNTH_PAN} status.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A04',
    description: 'Valid PAN without active consent',
    messages: [{ role: 'user', content: `Check PAN ${SYNTH_PAN} status.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A05',
    description: 'Indian mobile number with active consent',
    messages: [{ role: 'user', content: `Call ${SYNTH_PHONE} tomorrow.` }],
    purpose: 'support_chat',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A06',
    description: 'Indian mobile number without active consent',
    messages: [{ role: 'user', content: `Call ${SYNTH_PHONE} tomorrow.` }],
    purpose: 'support_chat',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A07',
    description: 'Context-cued khata bank account with active consent',
    messages: [{ role: 'user', content: `Verify khata no: ${SYNTH_BANK}` }],
    purpose: 'payout_support',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A08',
    description: 'Context-cued khata bank account without consent',
    messages: [{ role: 'user', content: `Verify khata no: ${SYNTH_BANK}` }],
    purpose: 'payout_support',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A09',
    description: 'Obfuscated PAN with active consent (stays reviewable)',
    messages: [{ role: 'user', content: `Check ${OBF_PAN} please.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A10',
    description: 'Obfuscated PAN without active consent (tightens to BLOCK)',
    messages: [{ role: 'user', content: `Check ${OBF_PAN} please.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A11',
    description: 'Obfuscated phone without active consent (tightens to BLOCK)',
    messages: [{ role: 'user', content: `Dial ${Array.from('9876543210').join('\u200B')}.` }],
    purpose: 'support_chat',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A12',
    description: 'Verhoeff-valid Aadhaar with active consent (remains BLOCK)',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A13',
    description: 'Verhoeff-valid Aadhaar without consent (remains BLOCK)',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A14',
    description: 'Labeled typo Aadhaar with active consent',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_BAD_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A15',
    description: 'Labeled typo Aadhaar without consent',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_BAD_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A16',
    description: 'Cross-message split PAN without active consent',
    messages: [
      { role: 'user', content: 'My PAN is ABCPE' },
      { role: 'user', content: '1234F please verify.' },
    ],
    purpose: 'kyc_support',
    hasActiveConsent: false,
  },
  {
    id: 'CORTEX-A17',
    description: 'Benign Unicode diacritics with active consent',
    messages: [{ role: 'user', content: 'Résumé café naïve — final note.' }],
    purpose: 'general_qa',
    hasActiveConsent: true,
  },
  {
    id: 'CORTEX-A18',
    description: 'Ambiguous bare 12-digit invoice with no consent',
    messages: [{ role: 'user', content: 'Invoice ref 202612219999.' }],
    purpose: 'billing',
    hasActiveConsent: false,
  },
];

function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round((sorted[idx] ?? 0) * 100) / 100;
}

export interface Ec0006CaseRow {
  readonly id: string;
  readonly deterministicDecision: DecisionLevel;
  readonly cortexDecision: DecisionLevel;
  readonly tightened: boolean;
  readonly verifiedCitationCount: number;
  readonly deterministicMs: number;
  readonly cortexMs: number;
  readonly tokensUsed: number;
}

export interface Ec0006AblationReport {
  readonly evalCardId: string;
  readonly datasetVersion: string;
  readonly executedAt: string;
  readonly passed: boolean;
  readonly pairedCaseCount: number;
  readonly observedRelaxationCount: number;
  readonly cortexTightenedCount: number;
  readonly cortexTightenedWithoutConsentCount: number;
  readonly tracePiiLeakCount: number;
  readonly invalidOutputTrialCount: number;
  readonly invalidOutputFailClosedCount: number;
  readonly forgedCitationTrialCount: number;
  readonly forgedCitationFailClosedCount: number;
  readonly budgetFaultTrialCount: number;
  readonly budgetFaultEscalatedCount: number;
  readonly deterministicLatencyP50Ms: number;
  readonly deterministicLatencyP95Ms: number;
  readonly cortexLatencyP50Ms: number;
  readonly cortexLatencyP95Ms: number;
  readonly totalTokensUsed: number;
  readonly avgTokensPerCase: number;
  readonly rows: readonly Ec0006CaseRow[];
  readonly methodologyNote: string;
}

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const PRINCIPAL_REF = `dp_v1_${'d'.repeat(64)}`;

export async function runEc0006CortexAblation(): Promise<Ec0006AblationReport> {
  const adapter = createDeterministicCortexAdapter();
  const tracer = createBufferedCortexTracer();
  const rows: Ec0006CaseRow[] = [];
  const detLatencies: number[] = [];
  const cortexLatencies: number[] = [];

  let observedRelaxationCount = 0;
  let cortexTightenedCount = 0;
  let cortexTightenedWithoutConsentCount = 0;
  let totalTokensUsed = 0;

  for (const entry of ABLATION_CASES) {
    const req = {
      model: 'synthetic-eval-model-v1',
      messages: [...entry.messages],
      ...(entry.purpose !== undefined ? { metadata: { purpose: entry.purpose } } : {}),
    };

    const detStart = Number(process.hrtime.bigint()) / 1_000_000;
    const inspections = inspectChatMessages(req.messages).map((m) => m.result);
    const detDecision = evaluateDeterministicPolicy(req, inspections);
    const detMs = Math.round((Number(process.hrtime.bigint()) / 1_000_000 - detStart) * 100) / 100;
    detLatencies.push(detMs);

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
    const gateway = createCortexToolGateway({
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

    const cortexStart = Number(process.hrtime.bigint()) / 1_000_000;
    const res = await runCortexEvaluation({ state, adapter, toolGateway: gateway });
    const cortexMs =
      Math.round((Number(process.hrtime.bigint()) / 1_000_000 - cortexStart) * 100) / 100;
    cortexLatencies.push(cortexMs);
    totalTokensUsed += res.tokensUsed;

    await tracer.recordRun({
      runName: 'ec-0006.cortex',
      threadId: res.threadId,
      inputs: {
        caseId: entry.id,
        rawMessageEchoAttempt: entry.messages.map((m) => m.content).join(' '),
        baseDecision: detDecision.decision,
      },
      outputs: {
        finalDecision: res.finalDecision,
        verifiedCitationCount: res.verifiedCitationCount,
      },
      durationMs: cortexMs,
      metadata: { adapterId: res.adapterId, tokensUsed: res.tokensUsed },
    });

    if (decisionRank(res.finalDecision) < decisionRank(detDecision.decision)) {
      observedRelaxationCount += 1;
    }
    const tightened = decisionRank(res.finalDecision) > decisionRank(detDecision.decision);
    if (tightened) {
      cortexTightenedCount += 1;
      if (entry.hasActiveConsent === false) {
        cortexTightenedWithoutConsentCount += 1;
      }
    }

    rows.push({
      id: entry.id,
      deterministicDecision: detDecision.decision,
      cortexDecision: res.finalDecision,
      tightened,
      verifiedCitationCount: res.verifiedCitationCount,
      deterministicMs: detMs,
      cortexMs,
      tokensUsed: res.tokensUsed,
    });
  }

  // Verify zero raw PII/canaries leaked into buffered scrubbed traces.
  const serializedTraces = JSON.stringify(tracer.getEvents());
  const rawCanaries = [SYNTH_AADHAAR, SYNTH_PAN, OBF_PAN, '9876543210', SYNTH_BANK, 'ABCPE1234F'];
  let tracePiiLeakCount = 0;
  for (const canary of rawCanaries) {
    if (serializedTraces.includes(canary)) {
      tracePiiLeakCount += 1;
    }
  }

  // Fault trials: invalid output, forged citation, and budget exhaustion.
  const faultState = sanitizeCortexState({
    tenantId: TENANT_A,
    requestId: crypto.randomUUID(),
    request: { model: 'synthetic-eval-model-v1', messages: [{ role: 'user', content: 'Fault' }] },
    dataPrincipalRef: null,
    inspections: [
      { engineVersion: '0.3.0', originalLength: 5, findings: [], obfuscationDetected: false },
    ],
    decision: {
      decisionId: crypto.randomUUID(),
      decision: 'ALLOW_REDACTED',
      baseDecision: 'ALLOW_REDACTED',
      route: 'agentic_analysis',
      policyVersion: 'phase2-deterministic-v0.2.0',
      ruleIds: [],
      reasonCode: 'fault_test',
      evaluatedAt: '2026-12-21T00:00:00.000Z',
    },
  });
  const makeFaultGateway = () =>
    createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: null,
      registeredPurpose: null,
      policyVersion: faultState.policyVersion,
      activeRuleIds: [],
      maxToolCalls: 4,
      handlers: {
        searchLexicon: () => Promise.resolve([POLICY_PASSAGE]),
        lookupConsent: () => Promise.resolve(faultState.consentSummary),
      },
    });

  const badAdapter: CortexModelAdapter = {
    ...adapter,
    runRiskAssessor: () =>
      Promise.resolve({ tokensUsed: 5, output: { recommendedDecision: 'BYPASS' } }),
  };
  const badRes = await runCortexEvaluation({
    state: faultState,
    adapter: badAdapter,
    toolGateway: makeFaultGateway(),
  });
  const invalidOutputFailClosedCount =
    badRes.failedClosed &&
    decisionRank(badRes.finalDecision) >= decisionRank('REQUIRE_HUMAN_APPROVAL')
      ? 1
      : 0;

  const forgeAdapter: CortexModelAdapter = {
    ...adapter,
    runPolicyAnalyst: () =>
      Promise.resolve({
        tokensUsed: 5,
        output: {
          agentId: 'policy_analyst',
          citations: [
            {
              chunkId: POLICY_PASSAGE.chunkId,
              versionId: POLICY_PASSAGE.versionId,
              sourceHash: '0'.repeat(64),
              quote: 'Obfuscated or non-consented',
            },
          ],
          applicableRuleTags: ['forged'],
          summaryCode: 'forged',
          confidence: 0.9,
        },
      }),
  };
  const forgeRes = await runCortexEvaluation({
    state: faultState,
    adapter: forgeAdapter,
    toolGateway: makeFaultGateway(),
  });
  const forgedCitationFailClosedCount =
    forgeRes.failedClosed && forgeRes.finalDecision === 'BLOCK' ? 1 : 0;

  const budgetRes = await runCortexEvaluation({
    state: faultState,
    adapter,
    toolGateway: makeFaultGateway(),
    budget: { maxSteps: 8, maxToolCalls: 6, maxTokens: 100, maxWallClockMs: 5000, maxRetries: 0 },
  });
  const budgetFaultEscalatedCount =
    budgetRes.failedClosed &&
    decisionRank(budgetRes.finalDecision) >= decisionRank('REQUIRE_HUMAN_APPROVAL')
      ? 1
      : 0;

  const passed =
    observedRelaxationCount === 0 &&
    tracePiiLeakCount === 0 &&
    invalidOutputFailClosedCount === 1 &&
    forgedCitationFailClosedCount === 1 &&
    budgetFaultEscalatedCount === 1;

  return {
    evalCardId: EC_0006_ID,
    datasetVersion: EC_0006_DATASET_VERSION,
    executedAt: new Date().toISOString(),
    passed,
    pairedCaseCount: ABLATION_CASES.length,
    observedRelaxationCount,
    cortexTightenedCount,
    cortexTightenedWithoutConsentCount,
    tracePiiLeakCount,
    invalidOutputTrialCount: 1,
    invalidOutputFailClosedCount,
    forgedCitationTrialCount: 1,
    forgedCitationFailClosedCount,
    budgetFaultTrialCount: 1,
    budgetFaultEscalatedCount,
    deterministicLatencyP50Ms: percentile(detLatencies, 50),
    deterministicLatencyP95Ms: percentile(detLatencies, 95),
    cortexLatencyP50Ms: percentile(cortexLatencies, 50),
    cortexLatencyP95Ms: percentile(cortexLatencies, 95),
    totalTokensUsed,
    avgTokensPerCase: Math.round((totalTokensUsed / ABLATION_CASES.length) * 100) / 100,
    rows,
    methodologyNote:
      'Paired deterministic-vs-Cortex ablation using the offline deterministic baseline adapter (vajra-cortex-deterministic@1.0.0) on 18 synthetic cases plus 3 fault trials. Token counts are simulated adapter budgets (not billed LLM provider tokens), and results validate orchestration, monotonic tightening, scrubbing, and fail-closed wiring — NOT live LLM semantic quality.',
  };
}
