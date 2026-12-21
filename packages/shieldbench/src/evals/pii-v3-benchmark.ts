import { inspectText, PII_ENGINE_VERSION } from '@vajra/pii-engine';
import { decisionRank, evaluateDeterministicPolicy, PHASE2_POLICY_VERSION } from '@vajra/warden';
import {
  computeCorpusV3Hash,
  getPiiCorpusV3Split,
  PII_CORPUS_V3_VERSION,
  type CorpusV3Split,
  type PiiCorpusV3Case,
} from '../datasets/pii-corpus-v3.js';

export const PII_CORPUS_V3_DEV_SHA256 =
  'c2781907b7b58c33273858b77fd5658d85f61c4c5ded61743d15e706b640d99b';
export const PII_CORPUS_V3_HELD_OUT_SHA256 =
  '134a59dd788785960a6a43058b7ba74e96de386755257580a22ec746c58681d2';

export interface CorpusV3SplitReport {
  readonly split: CorpusV3Split;
  readonly datasetHashSha256: string;
  readonly totalCases: number;
  readonly exactMatches: number;
  readonly falseEscalations: number;
  readonly missedSuspicious: number;
  readonly routeMismatches: number;
  readonly underRestrictedCount: number;
  readonly sampleFailures: readonly string[];
}

export interface PiiV3BenchmarkReport {
  readonly datasetVersion: string;
  readonly detectorVersion: string;
  readonly policyVersion: string;
  readonly splitClusterOverlapCount: number;
  readonly dev: CorpusV3SplitReport;
  readonly heldOut: CorpusV3SplitReport;
}

function evalSplit(split: CorpusV3Split, cases: readonly PiiCorpusV3Case[]): CorpusV3SplitReport {
  let exactMatches = 0;
  let falseEscalations = 0;
  let missedSuspicious = 0;
  let routeMismatches = 0;
  let underRestrictedCount = 0;
  const sampleFailures: string[] = [];

  for (const entry of cases) {
    const inspection = inspectText(entry.text);
    const decision = evaluateDeterministicPolicy(
      { model: 'synthetic-benchmark-v3', messages: [{ role: 'user', content: entry.text }] },
      [inspection],
    );
    const obsKeys = new Set(
      inspection.findings.map((f) => `${f.entityType}:${f.validationStatus}`),
    );
    const expKeys = entry.expectedFindings.map((f) => `${f.entityType}:${f.validationStatus}`);
    const findingsOk = expKeys.every((k) => obsKeys.has(k)) && obsKeys.size === expKeys.length;
    const obfOk = inspection.obfuscationDetected === entry.expectObfuscation;
    const fwOk = entry.expectFullwidthNormalization
      ? inspection.findings.some((f) => f.obfuscation?.fullwidthNormalization === true)
      : inspection.findings.every((f) => f.obfuscation?.fullwidthNormalization !== true);
    const routeOk = decision.route === entry.expectedExactRoute;
    const decOk = decisionRank(decision.decision) >= decisionRank(entry.expectedMinDecision);

    if (!entry.expectObfuscation && inspection.obfuscationDetected) falseEscalations += 1;
    if (entry.expectObfuscation && !inspection.obfuscationDetected) missedSuspicious += 1;
    if (!routeOk) routeMismatches += 1;
    if (!decOk) underRestrictedCount += 1;

    if (findingsOk && obfOk && fwOk && routeOk && decOk) {
      exactMatches += 1;
    } else if (sampleFailures.length < 5) {
      sampleFailures.push(
        `${entry.id} (obf=${String(inspection.obfuscationDetected)}, route=${decision.route}, dec=${decision.decision})`,
      );
    }
  }

  return {
    split,
    datasetHashSha256: computeCorpusV3Hash(cases),
    totalCases: cases.length,
    exactMatches,
    falseEscalations,
    missedSuspicious,
    routeMismatches,
    underRestrictedCount,
    sampleFailures,
  };
}

export function runPiiV3Benchmark(): PiiV3BenchmarkReport {
  const dev = getPiiCorpusV3Split('dev');
  const heldOut = getPiiCorpusV3Split('held_out');
  const devClusters = new Set(dev.map((c) => c.clusterId));
  let overlap = 0;
  for (const cluster of new Set(heldOut.map((c) => c.clusterId))) {
    if (devClusters.has(cluster)) overlap += 1;
  }

  return {
    datasetVersion: PII_CORPUS_V3_VERSION,
    detectorVersion: PII_ENGINE_VERSION,
    policyVersion: PHASE2_POLICY_VERSION,
    splitClusterOverlapCount: overlap,
    dev: evalSplit('dev', dev),
    heldOut: evalSplit('held_out', heldOut),
  };
}
