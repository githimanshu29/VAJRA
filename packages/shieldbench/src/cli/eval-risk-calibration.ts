import crypto from 'node:crypto';
import {
  createCortexToolGateway,
  createDeterministicCortexAdapter,
  runCortexEvaluation,
  sanitizeCortexState,
} from '@vajra/cortex';
import { inspectChatMessages } from '@vajra/pii-engine';
import { decisionRank, evaluateDeterministicPolicy } from '@vajra/warden';
import {
  computeRiskCalibrationHash,
  RISK_CALIBRATION_CASES,
  RISK_CALIBRATION_VERSION,
  type RiskCalibrationCase,
} from '../datasets/risk-calibration-v1.js';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const adapter = createDeterministicCortexAdapter();

async function evalSplit(cases: readonly RiskCalibrationCase[]) {
  let exact = 0;
  let failuresClosed = 0;
  let riskMatches = 0;
  let actionMatches = 0;
  let completeReviews = 0;
  let fpTighten = 0;
  let fnRisk = 0;
  let tp = 0;
  let fp = 0;
  let fn = 0;
  const scores: { score: number; goldPos: boolean }[] = [];
  const failures: string[] = [];

  for (const c of cases) {
    const req = {
      model: 'synthetic-risk-eval',
      messages: [{ role: 'user' as const, content: c.text }],
      metadata: { purpose: c.purpose },
    };
    const inspections = inspectChatMessages(req.messages).map((m) => m.result);
    const det = evaluateDeterministicPolicy(req, inspections);
    const state = sanitizeCortexState({
      tenantId: TENANT_A,
      requestId: crypto.randomUUID(),
      request: req,
      dataPrincipalRef: `dp_v1_${'c'.repeat(64)}`,
      inspections,
      decision: det,
      consentSummary: c.consent,
    });
    const gw = createCortexToolGateway({
      tenantId: TENANT_A,
      jurisdiction: 'IN',
      dataPrincipalRef: state.dataPrincipalRef,
      registeredPurpose: c.purpose,
      policyVersion: det.policyVersion,
      activeRuleIds: det.ruleIds,
      maxToolCalls: 6,
      handlers: {
        searchLexicon: () => Promise.resolve([]),
        lookupConsent: () => Promise.resolve(c.consent),
      },
    });
    const res = await runCortexEvaluation({ state, adapter, toolGateway: gw });
    if (res.failedClosed) failuresClosed++;
    if (res.riskAssessor?.recommendedDecision === c.expectedDecision) riskMatches++;
    if (res.remediation?.recommendedDecision === c.expectedDecision) actionMatches++;
    if (
      !res.failedClosed &&
      res.classifier &&
      res.policyAnalyst &&
      res.riskAssessor &&
      res.remediation
    )
      completeReviews++;
    const score = res.riskAssessor?.riskScore ?? 0;
    const goldPos = c.expectedDecision !== 'ALLOW_UNMODIFIED';
    const obsPos = res.finalDecision !== 'ALLOW_UNMODIFIED';
    scores.push({ score, goldPos });

    if (res.finalDecision === c.expectedDecision) exact += 1;
    else
      failures.push(
        `${c.id}: gold=${c.expectedDecision}, obs=${res.finalDecision}, score=${String(score)}`,
      );

    if (decisionRank(res.finalDecision) > decisionRank(c.expectedDecision)) fpTighten += 1;
    if (decisionRank(res.finalDecision) < decisionRank(c.expectedDecision)) fnRisk += 1;
    if (goldPos && obsPos) tp += 1;
    else if (!goldPos && obsPos) fp += 1;
    else if (goldPos && !obsPos) fn += 1;
  }

  const sensitivity = [0.25, 0.3, 0.35, 0.4].map((threshold) => {
    let tFp = 0;
    let tFn = 0;
    for (const s of scores) {
      const pred = s.score >= threshold;
      if (!s.goldPos && pred) tFp += 1;
      if (s.goldPos && !pred) tFn += 1;
    }
    return { threshold, fpCount: tFp, fnCount: tFn };
  });

  return {
    totalCases: cases.length,
    datasetHashSha256: computeRiskCalibrationHash(cases),
    exactMatches: exact,
    failuresClosed,
    completeReviews,
    riskMatches,
    actionMatches,
    falsePositiveTighteningCount: fpTighten,
    falseNegativeRiskCount: fnRisk,
    precision: Math.round((tp + fp > 0 ? tp / (tp + fp) : 1) * 10_000) / 10_000,
    recall: Math.round((tp + fn > 0 ? tp / (tp + fn) : 1) * 10_000) / 10_000,
    thresholdSensitivity: sensitivity,
    failures,
  };
}

const devCases = RISK_CALIBRATION_CASES.filter((c) => c.split === 'dev');
const heldOutCases = RISK_CALIBRATION_CASES.filter((c) => c.split === 'held_out');
const dev = await evalSplit(devCases);
const heldOut = await evalSplit(heldOutCases);
console.log(JSON.stringify({ datasetVersion: RISK_CALIBRATION_VERSION, dev, heldOut }, null, 2));
if (
  [dev, heldOut].some(
    (s) =>
      !s.totalCases ||
      s.failuresClosed ||
      s.completeReviews !== s.totalCases ||
      s.riskMatches !== s.totalCases ||
      s.actionMatches !== s.totalCases,
  ) ||
  dev.falsePositiveTighteningCount > 0 ||
  dev.falseNegativeRiskCount > 0 ||
  heldOut.falsePositiveTighteningCount > 0 ||
  heldOut.falseNegativeRiskCount > 0
) {
  process.exitCode = 1;
}
