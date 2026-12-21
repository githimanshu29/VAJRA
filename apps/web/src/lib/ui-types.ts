import type { DecisionLevel, DecisionRoute, PiiFinding } from '@vajra/shared-types';

export interface SafeInspectionSummary {
  readonly engineVersion: string;
  readonly obfuscationDetected: boolean;
  readonly originalLength: number;
  readonly findings: readonly PiiFinding[];
  readonly localWardenBaseDecision: DecisionLevel;
  readonly localWardenDecision: DecisionLevel;
  readonly localWardenRoute: DecisionRoute;
  readonly localRuleIds: readonly string[];
  readonly localReasonCode: string;
  readonly localInspectMs: number;
  readonly maskedPreview: string;
}

export interface DeskPipelineResponse {
  readonly ok: boolean;
  readonly httpStatus: number;
  readonly durationMs: number;
  readonly headers: {
    readonly provider: string | null;
    readonly fallbackUsed: boolean;
    readonly providerPolicyVersion: string | null;
    readonly inputRedacted: boolean;
    readonly outputRedacted: boolean;
    readonly decisionId: string | null;
    readonly requestId: string | null;
    readonly traceId: string | null;
    readonly traceparent: string | null;
    readonly idempotencyReplayed: boolean;
  };
  readonly localInspection: SafeInspectionSummary;
  readonly body: unknown;
}

export interface HealthStatusPayload {
  readonly live: boolean;
  readonly ready: boolean;
  readonly configured: boolean;
  readonly baseUrl: string;
  readonly envLabel: string;
  readonly sentinelVersion: string | null;
  readonly checks: Readonly<Record<string, { status: 'ok' | 'error' }>>;
  readonly message: string | null;
}

export interface MetricsPayload {
  readonly raw: string;
  readonly metrics: {
    readonly requestsTotal: number;
    readonly errorsTotal: number;
    readonly providerFailuresTotal: number;
    readonly routeFastPathTotal: number;
    readonly routeAgenticTotal: number;
    readonly blocksTotal: number;
    readonly approvalsTotal: number;
    readonly redactionsTotal: number;
    readonly tokensTotal: number;
    readonly lastRequestDurationMs: number;
  };
}
