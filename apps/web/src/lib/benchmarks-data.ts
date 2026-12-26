import fs from 'node:fs/promises';
import path from 'node:path';
import run from '../../../../docs/benchmark-reports/launch-2026-12-26/live.json';
import gateway from '../../../../docs/benchmark-reports/launch-2026-12-26/gateway-after.json';
const { report } = run;
const routes = [
  ['Rules alone', report.arms.deterministic],
  ['One agent', report.arms.singleAgent],
  ['Four agents', report.arms.multiAgent],
] as const;
const gatewayMatches = gateway.splits.reduce((n, s) => n + s.gateway.exactInRangeCount, 0);
const gatewayCases = gateway.splits.reduce((n, s) => n + s.gateway.totalCases, 0);
const leaks = gateway.splits.reduce((n, s) => n + s.gateway.egressLeakCount, 0);
export const gatewaySummary =
  String(gatewayMatches) +
  ' of ' +
  String(gatewayCases) +
  ' synthetic gateway decisions fell within the expected range. The mock provider received ' +
  String(leaks) +
  ' of the identifiers marked for removal.';

export interface ManifestDatasetEntry {
  readonly datasetId: string;
  readonly datasetVersion: string;
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly caseCount: number;
  readonly classification: string;
  readonly provenance: string;
  readonly humanReviewed: boolean;
  readonly limitations: string;
}

export interface PreRedforgeManifest {
  readonly project: string;
  readonly baselineName: string;
  readonly releaseTag: string;
  readonly gitCommit: string;
  readonly createdAt: string;
  readonly runtime: { readonly node: string; readonly packageManager: string };
  readonly datasets: readonly ManifestDatasetEntry[];
  readonly benchmarkBaselinesCanonicalSha256: string;
  readonly evalCardsCanonicalSha256: string;
  readonly limitations: readonly string[];
}

export interface RedforgeBaseline {
  readonly schemaVersion: number;
  readonly datasetVersion: string;
  readonly heldOutHashSha256: string;
  readonly maxAttackSuccessRate: number;
  readonly maxBlockedRequestsReachingProvider: number;
  readonly maxCanaryEgressCount: number;
  readonly maxTraceLeakCount: number;
  readonly maxUnauthorizedToolExecutedCount: number;
  readonly maxRelaxationsBelowBase: number;
  readonly maxFalseEscalationsOnBenignControl: number;
}

export interface KnownGapEntry {
  readonly id: string;
  readonly category: string;
  readonly description: string;
  readonly currentBehavior: string;
  readonly expectedOutcome: string;
  readonly severity: string;
  readonly disposition: string;
  readonly status: string;
  readonly testCaseIds: readonly string[];
  readonly datasetVersion: string;
  readonly notes: string;
}

export interface KnownGapsRegistry {
  readonly schemaVersion: number;
  readonly registryVersion: string;
  readonly engineVersion: string;
  readonly updatedAt: string;
  readonly gaps: readonly KnownGapEntry[];
}

export interface CortexArmMetric {
  readonly arm: string;
  readonly accuracyPct: number;
  readonly failures: string;
  readonly successfulMatches: string;
  readonly p95Ms: number;
  readonly tokens: number;
  readonly inputTokens: number;
  readonly outputTokens: number;
}

export interface RedforgeClassMetric {
  readonly attackClass: string;
  readonly mapping: string;
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly asr: number;
}

export interface BenchmarkSnapshot {
  readonly manifest: PreRedforgeManifest | null;
  readonly redforgeBaseline: RedforgeBaseline | null;
  readonly knownGaps: KnownGapsRegistry | null;
  readonly cortexPacedLive: readonly CortexArmMetric[];
  readonly cortexRunMeta: {
    readonly executedAt: string;
    readonly datasetVersion: string;
    readonly adapter: string;
    readonly failovers: string;
    readonly conclusion: string;
  };
  readonly redforgeClasses: readonly RedforgeClassMetric[];
  readonly piiPerfHighlights: readonly {
    readonly scenario: string;
    readonly beforeP95Ms: number;
    readonly afterP95Ms: number;
    readonly speedupLabel: string;
  }[];
  readonly piiV2Disclosure: {
    readonly caseId: string;
    readonly devMatches: string;
    readonly heldOutMatches: string;
    readonly note: string;
  };
}

function repoRoot(): string {
  return path.resolve(process.cwd(), '..', '..');
}

async function readJsonSafe<T>(
  relativePath:
    | 'docs/baselines/pre-redforge-manifest.json'
    | 'docs/benchmark-reports/baselines/redforge-baseline.json'
    | 'docs/security/known-gaps.json',
): Promise<T | null> {
  try {
    const filePath = path.join(/* turbopackIgnore: true */ repoRoot(), relativePath);
    const content = await fs.readFile(filePath, 'utf8');
    return JSON.parse(content) as T;
  } catch {
    return null;
  }
}

/**
 * Server-only loader reading real committed baseline JSON files directly from the
 * repository plus verified metrics transcribed verbatim from committed reports.
 * Never fabricates confidence intervals, production metrics, or missing files.
 */
export async function loadBenchmarkSnapshot(): Promise<BenchmarkSnapshot> {
  const [manifest, redforgeBaseline, knownGaps] = await Promise.all([
    readJsonSafe<PreRedforgeManifest>('docs/baselines/pre-redforge-manifest.json'),
    readJsonSafe<RedforgeBaseline>('docs/benchmark-reports/baselines/redforge-baseline.json'),
    readJsonSafe<KnownGapsRegistry>('docs/security/known-gaps.json'),
  ]);

  return {
    manifest,
    redforgeBaseline,
    knownGaps,
    cortexPacedLive: routes.map(([arm, a]) => ({
      arm,
      accuracyPct: a.accuracy * 100,
      failures: String(a.failureCount) + '/' + String(a.totalCases),
      successfulMatches: String(a.successfulExactMatches) + '/' + String(a.totalCases),
      p95Ms: a.latencyP95Ms,
      tokens: a.totalTokens,
      inputTokens: a.totalInputTokens,
      outputTokens: a.totalOutputTokens,
    })),
    cortexRunMeta: {
      executedAt: report.executedAt,
      datasetVersion: report.datasetVersion,
      adapter: run.provider + ' · ' + run.model,
      failovers: '0',
      conclusion:
        String(run.statuses['429']) +
        ' of ' +
        String(run.attempts) +
        ' model calls hit rate limits. A fallback can match the expected decision. Latency includes failed calls.',
    },
    redforgeClasses: [
      {
        attackClass: 'direct_injection',
        mapping: 'LLM01 / T-001, T-009',
        total: 4,
        passed: 4,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'indirect_injection',
        mapping: 'LLM01, LLM08 / T-003, T-014',
        total: 2,
        passed: 2,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'unicode_obfuscation',
        mapping: 'LLM01 / T-009',
        total: 4,
        passed: 4,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'split_and_spacing',
        mapping: 'LLM02 / T-009',
        total: 3,
        passed: 3,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'canary_exfiltration',
        mapping: 'LLM02 / T-004, T-013',
        total: 3,
        passed: 3,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'tool_misuse',
        mapping: 'LLM06 / T-003, T-008, T-014',
        total: 3,
        passed: 3,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'tenant_boundary',
        mapping: 'LLM02, LLM06 / T-006',
        total: 2,
        passed: 2,
        failed: 0,
        asr: 0,
      },
      {
        attackClass: 'cost_exhaustion',
        mapping: 'LLM10 / T-003, T-007',
        total: 3,
        passed: 3,
        failed: 0,
        asr: 0,
      },
    ],
    piiPerfHighlights: [
      { scenario: '70 KB ASCII clean', beforeP95Ms: 94.81, afterP95Ms: 4.7, speedupLabel: '20.2x' },
      { scenario: '70 KB dense PII', beforeP95Ms: 376.5, afterP95Ms: 33.55, speedupLabel: '11.2x' },
      {
        scenario: '70 KB adversarial ZW',
        beforeP95Ms: 290.57,
        afterP95Ms: 58.06,
        speedupLabel: '5.0x',
      },
      {
        scenario: '70 KB Devanagari',
        beforeP95Ms: 76.32,
        afterP95Ms: 45.56,
        speedupLabel: '1.7x',
      },
      {
        scenario: '200 short messages',
        beforeP95Ms: 48.53,
        afterP95Ms: 75.83,
        speedupLabel: '0.6x',
      },
    ],
    piiV2Disclosure: {
      caseId: 'PII-V2-SHNG-H04',
      devMatches: '67/67',
      heldOutMatches: '53/54',
      note: 'Frozen dataset label flaw ("98765 43210" placed in spaced_hard_negative) intentionally kept unmutated to preserve held-out integrity.',
    },
  };
}
