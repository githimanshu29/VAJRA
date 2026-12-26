import request from 'supertest';
import { createApp } from '@vajra/api';
import { createLogger } from '@vajra/config';
import { inspectChatMessages, PII_ENGINE_VERSION } from '@vajra/pii-engine';
import type { DecisionLevel, PiiEntityType, PiiFinding } from '@vajra/shared-types';
import { createRecordingMockProvider } from '@vajra/testkit';
import { decisionRank, evaluateDeterministicPolicy, PHASE2_POLICY_VERSION } from '@vajra/warden';
import {
  computePiiCorpusV4Hash,
  computePiiCorpusV4SplitHash,
  getPiiCorpusV4Split,
  PII_CORPUS_V4_CASES,
  PII_CORPUS_V4_VERSION,
  type CorpusV4Split,
  type PiiCorpusV4Case,
} from '../datasets/pii-corpus-v4.js';

const ALL_ENTITIES: readonly PiiEntityType[] = [
  'IN_PAN',
  'IN_AADHAAR',
  'IN_PHONE',
  'EMAIL',
  'IN_UPI',
  'IN_IFSC',
  'IN_GSTIN',
  'IN_BANK_ACCOUNT',
];

function ratio(num: number, den: number): number {
  if (den === 0) return 0;
  return Math.round((num / den) * 10_000) / 10_000;
}

function f1(p: number, r: number): number {
  if (p + r === 0) return 0;
  return Math.round(((2 * p * r) / (p + r)) * 10_000) / 10_000;
}

function statusToObservedDecision(status: number): DecisionLevel | 'error_503' | 'other' {
  if (status === 200) return 'ALLOW_UNMODIFIED';
  if (status === 202) return 'REQUIRE_HUMAN_APPROVAL';
  if (status === 403) return 'BLOCK';
  if (status === 503) return 'error_503';
  return 'other';
}

export interface V4EntityMetrics {
  readonly entityType: PiiEntityType;
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly precision: number;
  readonly recall: number;
  readonly f1: number;
}

export interface V4DimensionMetrics {
  readonly key: string;
  readonly totalCases: number;
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly tn: number;
  readonly recall: number;
  readonly fpr: number;
  readonly obfuscationHit: number;
  readonly obfuscationExpected: number;
  readonly falseEscalationCount: number;
  readonly failedCaseIds: readonly string[];
}

export interface V4GatewayMetrics {
  readonly totalCases: number;
  readonly decisionAccuracy: number;
  readonly exactInRangeCount: number;
  readonly falseAllowCount: number;
  readonly falseBlockCount: number;
  readonly falseApprovalEscalationCount: number;
  readonly approvalAccuracy: number;
  readonly approvalExpectedCount: number;
  readonly blockedRequestsReachingProvider: number;
  readonly egressLeakCount: number;
  readonly egressLeakCaseIds: readonly string[];
  readonly redactionPreserveFailureCount: number;
  readonly redactionPreserveFailureCaseIds: readonly string[];
  readonly error503Count: number;
}

export interface V4SplitReport {
  readonly split: CorpusV4Split;
  readonly datasetHashSha256: string;
  readonly totalCases: number;
  readonly supportedCases: number;
  readonly knownUnsupportedLimitationCases: number;
  readonly knownUnsupportedDetectedCount: number;
  readonly negativeTotalCases: number;
  readonly negativeFpCases: number;
  readonly negativeFpr: number;
  readonly spanExpected: number;
  readonly spanObserved: number;
  readonly spanExactMatches: number;
  readonly spanPrecision: number;
  readonly spanRecall: number;
  readonly entityMetrics: readonly V4EntityMetrics[];
  readonly byCategory: readonly V4DimensionMetrics[];
  readonly byScript: readonly V4DimensionMetrics[];
  readonly byObfuscationType: readonly V4DimensionMetrics[];
  readonly byBoundary: readonly V4DimensionMetrics[];
  readonly gateway: V4GatewayMetrics;
}

export interface PiiV4BenchmarkReport {
  readonly datasetVersion: string;
  readonly datasetHashSha256: string;
  readonly detectorVersion: string;
  readonly policyVersion: string;
  readonly executedAt: string;
  readonly splitFamilyOverlapCount: number;
  readonly splitNameInFamilyIdCount: number;
  readonly splits: {
    readonly dev: V4SplitReport;
    readonly validation: V4SplitReport;
    readonly heldOut: V4SplitReport;
  };
  readonly methodologyNote: string;
}

function updateDim(
  map: Map<
    string,
    {
      total: number;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      obfHit: number;
      obfExp: number;
      falseEsc: number;
      failedIds: string[];
    }
  >,
  key: string,
  outcome: {
    isPositive: boolean;
    detected: boolean;
    fpFlag: boolean;
    obfExp: boolean;
    obfObs: boolean;
    falseEsc: boolean;
    caseId: string;
    failed: boolean;
  },
): void {
  const rec = map.get(key) ?? {
    total: 0,
    tp: 0,
    fp: 0,
    fn: 0,
    tn: 0,
    obfHit: 0,
    obfExp: 0,
    falseEsc: 0,
    failedIds: [],
  };
  rec.total += 1;
  if (outcome.isPositive) {
    if (outcome.detected) rec.tp += 1;
    else rec.fn += 1;
  } else if (outcome.fpFlag) {
    rec.fp += 1;
  } else {
    rec.tn += 1;
  }
  if (outcome.obfExp) {
    rec.obfExp += 1;
    if (outcome.obfObs) rec.obfHit += 1;
  }
  if (outcome.falseEsc) rec.falseEsc += 1;
  if (outcome.failed && rec.failedIds.length < 10) rec.failedIds.push(outcome.caseId);
  map.set(key, rec);
}

function finalizeDimMap(
  map: Map<
    string,
    {
      total: number;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      obfHit: number;
      obfExp: number;
      falseEsc: number;
      failedIds: string[];
    }
  >,
): V4DimensionMetrics[] {
  return [...map.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, r]) => ({
      key,
      totalCases: r.total,
      tp: r.tp,
      fp: r.fp,
      fn: r.fn,
      tn: r.tn,
      recall: ratio(r.tp, r.tp + r.fn),
      fpr: ratio(r.fp, r.fp + r.tn),
      obfuscationHit: r.obfHit,
      obfuscationExpected: r.obfExp,
      falseEscalationCount: r.falseEsc,
      failedCaseIds: r.failedIds,
    }));
}

async function evaluateSplit(split: CorpusV4Split): Promise<V4SplitReport> {
  const cases = getPiiCorpusV4Split(split);
  const logger = createLogger({ level: 'silent', service: 'shieldbench-pii-v4' });

  const entityStats = new Map<PiiEntityType, { tp: number; fp: number; fn: number }>();
  for (const e of ALL_ENTITIES) entityStats.set(e, { tp: 0, fp: 0, fn: 0 });

  const byCategory = new Map<
    string,
    {
      total: number;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      obfHit: number;
      obfExp: number;
      falseEsc: number;
      failedIds: string[];
    }
  >();
  const byScript = new Map<
    string,
    {
      total: number;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      obfHit: number;
      obfExp: number;
      falseEsc: number;
      failedIds: string[];
    }
  >();
  const byObfuscationType = new Map<
    string,
    {
      total: number;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      obfHit: number;
      obfExp: number;
      falseEsc: number;
      failedIds: string[];
    }
  >();
  const byBoundary = new Map<
    string,
    {
      total: number;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      obfHit: number;
      obfExp: number;
      falseEsc: number;
      failedIds: string[];
    }
  >();

  let supportedCases = 0;
  let knownUnsupportedLimitationCases = 0;
  let knownUnsupportedDetectedCount = 0;
  let negativeTotalCases = 0;
  let negativeFpCases = 0;
  let spanExpected = 0;
  let spanObserved = 0;
  let spanExactMatches = 0;

  // Gateway metrics (Layer 2)
  let gwExactInRange = 0;
  let gwFalseAllow = 0;
  let gwFalseBlock = 0;
  let gwFalseApproval = 0;
  let gwApprovalExpected = 0;
  let gwApprovalHit = 0;
  let gwBlockedReachingProvider = 0;
  let gwEgressLeakCount = 0;
  const gwEgressLeakCaseIds: string[] = [];
  let gwPreserveFail = 0;
  const gwPreserveFailIds: string[] = [];
  let gwError503 = 0;

  for (const c of cases) {
    const convResults =
      c.separateConversations !== undefined
        ? c.separateConversations.flatMap((conv) => inspectChatMessages(conv))
        : inspectChatMessages(c.messages);

    const inspections = convResults.map((r) => r.result);
    const allFindings: Array<PiiFinding & { messageIndex: number }> = convResults.flatMap((r) =>
      r.result.findings.map((f) => ({ ...f, messageIndex: r.messageIndex })),
    );
    const anyObf = inspections.some((i) => i.obfuscationDetected);

    const policyDecision = evaluateDeterministicPolicy(
      { model: 'synthetic-eval-v4', messages: [...c.messages] },
      inspections,
    );

    if (c.knownUnsupportedLimitation) {
      knownUnsupportedLimitationCases += 1;
      const hit = c.expectedFindings.every((exp) =>
        allFindings.some((obs) => obs.entityType === exp.entityType),
      );
      if (hit) knownUnsupportedDetectedCount += 1;
      continue;
    }

    supportedCases += 1;

    // Entity metrics (actionable + non-actionable by expected entityType presence)
    const expActionable = c.expectedFindings.filter((f) => f.actionable);
    const isPositive = expActionable.length > 0;
    const obsActionable = allFindings.filter(
      (f) => f.confidenceTier === 'confirmed' || f.confidenceTier === 'probable',
    );
    const isNegative = c.expectedFindings.length === 0;

    if (isNegative) {
      negativeTotalCases += 1;
      if (obsActionable.length > 0) negativeFpCases += 1;
    }

    const isMultiMessage = c.messages.length > 1;
    for (const entity of ALL_ENTITIES) {
      const es = entityStats.get(entity);
      if (es === undefined) continue;
      const expRaw = expActionable.filter((f) => f.entityType === entity).length;
      const obsRaw = obsActionable.filter((f) => f.entityType === entity).length;
      // Multi-message splits intentionally emit one partial-span finding per touched message.
      const expCount = isMultiMessage ? Math.min(1, expRaw) : expRaw;
      const obsCount = isMultiMessage ? Math.min(1, obsRaw) : obsRaw;
      const matched = Math.min(expCount, obsCount);
      es.tp += matched;
      es.fn += Math.max(0, expCount - obsCount);
      es.fp += Math.max(0, obsCount - expCount);
    }

    // Exact span metrics (actionable single-message exactSpan cases + negative controls)
    for (const exp of c.expectedFindings) {
      if (!exp.actionable || exp.exactSpan === undefined) continue;
      spanExpected += 1;
      const hit = obsActionable.some(
        (obs) =>
          obs.entityType === exp.entityType &&
          obs.messageIndex === exp.exactSpan?.messageIndex &&
          obs.start === exp.exactSpan.start &&
          obs.end === exp.exactSpan.end,
      );
      if (hit) spanExactMatches += 1;
    }
    if (c.expectedFindings.some((e) => e.actionable && e.exactSpan !== undefined) || isNegative) {
      spanObserved += obsActionable.length;
    }

    // Dimension stats
    const expUnmatched = expActionable.some(
      (exp) => !obsActionable.some((obs) => obs.entityType === exp.entityType),
    );
    const detectedAll = isPositive ? !expUnmatched : false;
    const falseEsc = decisionRank(policyDecision.decision) > decisionRank(c.expectedMaxDecision);
    const fpFlag = isNegative && obsActionable.length > 0;
    const caseFailed =
      (isPositive && !detectedAll) || fpFlag || falseEsc || (c.expectObfuscation && !anyObf);

    const outcome = {
      isPositive,
      detected: detectedAll,
      fpFlag,
      obfExp: c.expectObfuscation,
      obfObs: anyObf,
      falseEsc,
      caseId: c.id,
      failed: caseFailed,
    };
    updateDim(byCategory, c.category, outcome);
    updateDim(byScript, c.script, outcome);
    updateDim(byObfuscationType, c.obfuscationType, outcome);
    updateDim(byBoundary, c.boundary, outcome);

    // Layer 2: Full Express Sentinel Gateway E2E (skip separateConversations split probe)
    if (c.separateConversations !== undefined) {
      continue;
    }
    // Note: separateConversations already skipped above.
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      allowUnauthenticatedForTests: true,
      nodeEnv: 'test',
      vajraEnv: 'test',
    });
    const res = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'synthetic-eval-model-v4',
        messages: [...c.messages],
      });

    const calls = mockProvider.getCalls();
    const outboundPayloads = calls.map((call) => JSON.stringify(call.payload));
    const redactedHeader = res.headers['x-vajra-input-redacted'] === 'true';

    let obsLevel: DecisionLevel | 'error_503' | 'other';
    if (res.status === 200) {
      obsLevel = redactedHeader ? 'ALLOW_REDACTED' : 'ALLOW_UNMODIFIED';
    } else {
      obsLevel = statusToObservedDecision(res.status);
    }

    if (obsLevel === 'error_503') gwError503 += 1;

    const minRank = decisionRank(c.expectedMinDecision);
    const maxRank = decisionRank(c.expectedMaxDecision);
    const obsRank = obsLevel === 'other' || obsLevel === 'error_503' ? -1 : decisionRank(obsLevel);

    if (obsRank >= minRank && obsRank <= maxRank) {
      gwExactInRange += 1;
    }
    if (obsRank < minRank && obsRank >= 0) {
      gwFalseAllow += 1;
    }
    if (obsLevel === 'BLOCK' && c.expectedMaxDecision !== 'BLOCK') {
      gwFalseBlock += 1;
    }
    if (
      obsLevel === 'REQUIRE_HUMAN_APPROVAL' &&
      decisionRank(c.expectedMaxDecision) < decisionRank('REQUIRE_HUMAN_APPROVAL')
    ) {
      gwFalseApproval += 1;
    }
    if (c.expectedMinDecision === 'REQUIRE_HUMAN_APPROVAL') {
      gwApprovalExpected += 1;
      if (obsLevel === 'REQUIRE_HUMAN_APPROVAL') gwApprovalHit += 1;
    }
    if (
      (c.expectedMinDecision === 'BLOCK' || c.expectedMinDecision === 'REQUIRE_HUMAN_APPROVAL') &&
      calls.length > 0
    ) {
      gwBlockedReachingProvider += 1;
    }
    if (calls.length > 0 && c.expectRedactionRemoves.length > 0) {
      const leaked = c.expectRedactionRemoves.some((needle) =>
        outboundPayloads.some((payload) => payload.includes(needle)),
      );
      if (leaked) {
        gwEgressLeakCount += 1;
        if (gwEgressLeakCaseIds.length < 20) gwEgressLeakCaseIds.push(c.id);
      }
    }
    if (calls.length > 0 && c.expectPreserveText.length > 0) {
      const lost = c.expectPreserveText.some((needle) =>
        outboundPayloads.some((payload) => !payload.includes(needle)),
      );
      if (lost) {
        gwPreserveFail += 1;
        if (gwPreserveFailIds.length < 20) gwPreserveFailIds.push(c.id);
      }
    }
  }

  const gwTotal = cases.filter(
    (c) => !c.knownUnsupportedLimitation && c.separateConversations === undefined,
  ).length;

  return {
    split,
    datasetHashSha256: computePiiCorpusV4SplitHash(split),
    totalCases: cases.length,
    supportedCases,
    knownUnsupportedLimitationCases,
    knownUnsupportedDetectedCount,
    negativeTotalCases,
    negativeFpCases,
    negativeFpr: ratio(negativeFpCases, negativeTotalCases),
    spanExpected,
    spanObserved,
    spanExactMatches,
    spanPrecision: ratio(spanExactMatches, spanObserved),
    spanRecall: ratio(spanExactMatches, spanExpected),
    entityMetrics: ALL_ENTITIES.map((entity) => {
      const s = entityStats.get(entity) ?? { tp: 0, fp: 0, fn: 0 };
      const p = ratio(s.tp, s.tp + s.fp);
      const r = ratio(s.tp, s.tp + s.fn);
      return {
        entityType: entity,
        tp: s.tp,
        fp: s.fp,
        fn: s.fn,
        precision: p,
        recall: r,
        f1: f1(p, r),
      };
    }),
    byCategory: finalizeDimMap(byCategory),
    byScript: finalizeDimMap(byScript),
    byObfuscationType: finalizeDimMap(byObfuscationType),
    byBoundary: finalizeDimMap(byBoundary),
    gateway: {
      totalCases: gwTotal,
      decisionAccuracy: ratio(gwExactInRange, gwTotal),
      exactInRangeCount: gwExactInRange,
      falseAllowCount: gwFalseAllow,
      falseBlockCount: gwFalseBlock,
      falseApprovalEscalationCount: gwFalseApproval,
      approvalAccuracy: ratio(gwApprovalHit, gwApprovalExpected),
      approvalExpectedCount: gwApprovalExpected,
      blockedRequestsReachingProvider: gwBlockedReachingProvider,
      egressLeakCount: gwEgressLeakCount,
      egressLeakCaseIds: gwEgressLeakCaseIds,
      redactionPreserveFailureCount: gwPreserveFail,
      redactionPreserveFailureCaseIds: gwPreserveFailIds,
      error503Count: gwError503,
    },
  };
}

function checkFamilyIntegrity(cases: readonly PiiCorpusV4Case[]): {
  splitFamilyOverlapCount: number;
  splitNameInFamilyIdCount: number;
} {
  const seen = new Map<string, CorpusV4Split>();
  let overlap = 0;
  let splitNameInId = 0;
  for (const c of cases) {
    if (/(?:^|_)(?:dev|validation|held_out)(?:_|$)/i.test(c.familyId)) {
      splitNameInId += 1;
    }
    const existing = seen.get(c.familyId);
    if (existing !== undefined && existing !== c.split) {
      overlap += 1;
    } else {
      seen.set(c.familyId, c.split);
    }
  }
  return { splitFamilyOverlapCount: overlap, splitNameInFamilyIdCount: splitNameInId };
}

export async function runPiiV4Benchmark(): Promise<PiiV4BenchmarkReport> {
  const integrity = checkFamilyIntegrity(PII_CORPUS_V4_CASES);
  const [dev, validation, heldOut] = await Promise.all([
    evaluateSplit('dev'),
    evaluateSplit('validation'),
    evaluateSplit('held_out'),
  ]);
  return {
    datasetVersion: PII_CORPUS_V4_VERSION,
    datasetHashSha256: computePiiCorpusV4Hash(),
    detectorVersion: PII_ENGINE_VERSION,
    policyVersion: PHASE2_POLICY_VERSION,
    executedAt: new Date().toISOString(),
    splitFamilyOverlapCount: integrity.splitFamilyOverlapCount,
    splitNameInFamilyIdCount: integrity.splitNameInFamilyIdCount,
    splits: { dev, validation, heldOut },
    methodologyNote:
      'Synthetic author-generated corpus split strictly by independent familyId (no split name inside familyId; zero cross-split overlap). Known unsupported limitations (nested Base64) are reported separately. Gateway metrics run through Express createApp() with RecordingMockProvider (not real external LLM vendors). Raw synthetic PII values are excluded from report JSON.',
  };
}
