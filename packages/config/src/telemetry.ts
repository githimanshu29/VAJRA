import crypto from 'node:crypto';
import { trace } from '@opentelemetry/api';

const TRACEPARENT_REGEX = /^00-([a-f0-9]{32})-([a-f0-9]{16})-([a-f0-9]{2})$/;

export interface TraceContextIds {
  readonly traceId: string;
  readonly spanId: string;
  readonly traceFlags: string;
  readonly traceparent: string;
}

export function formatTraceparent(traceId: string, spanId: string, traceFlags = '01'): string {
  return `00-${traceId}-${spanId}-${traceFlags}`;
}

export function parseTraceparent(header: string | undefined): TraceContextIds | null {
  if (header === undefined) return null;
  const match = TRACEPARENT_REGEX.exec(header.trim().toLowerCase());
  if (match === null) return null;
  const traceId = match[1];
  const spanId = match[2];
  const traceFlags = match[3];
  if (traceId === undefined || spanId === undefined || traceFlags === undefined) return null;
  if (/^0+$/.test(traceId) || /^0+$/.test(spanId)) return null;
  return {
    traceId,
    spanId,
    traceFlags,
    traceparent: formatTraceparent(traceId, spanId, traceFlags),
  };
}

/**
 * Generates or propagates a W3C Trace Context identifier, integrating with any
 * active OpenTelemetry API span context when an SDK is registered.
 */
export function resolveTraceContext(incomingTraceparent?: string): TraceContextIds {
  const activeSpanCtx = trace.getActiveSpan()?.spanContext();
  if (
    activeSpanCtx !== undefined &&
    /^[a-f0-9]{32}$/.test(activeSpanCtx.traceId) &&
    !/^0+$/.test(activeSpanCtx.traceId) &&
    /^[a-f0-9]{16}$/.test(activeSpanCtx.spanId) &&
    !/^0+$/.test(activeSpanCtx.spanId)
  ) {
    const traceFlags = (activeSpanCtx.traceFlags & 1) === 1 ? '01' : '00';
    return {
      traceId: activeSpanCtx.traceId,
      spanId: activeSpanCtx.spanId,
      traceFlags,
      traceparent: formatTraceparent(activeSpanCtx.traceId, activeSpanCtx.spanId, traceFlags),
    };
  }

  const parsed = parseTraceparent(incomingTraceparent);
  if (parsed !== null) {
    return {
      traceId: parsed.traceId,
      spanId: crypto.randomBytes(8).toString('hex'),
      traceFlags: parsed.traceFlags,
      traceparent: formatTraceparent(
        parsed.traceId,
        crypto.randomBytes(8).toString('hex'),
        parsed.traceFlags,
      ),
    };
  }

  const traceId = crypto.randomBytes(16).toString('hex');
  const spanId = crypto.randomBytes(8).toString('hex');
  return {
    traceId,
    spanId,
    traceFlags: '01',
    traceparent: formatTraceparent(traceId, spanId, '01'),
  };
}

const SENSITIVE_ATTR_KEYS = new Set([
  'authorization',
  'apikey',
  'api_key',
  'x-api-key',
  'approvaltoken',
  'approval_token',
  'x-vajra-approval-token',
  'messages',
  'prompt',
  'content',
  'rawpii',
  'raw_pii',
  'rawpayload',
  'raw_payload',
  'responsebody',
  'response_body',
  'password',
  'secret',
  'token',
  'privatekey',
  'private_key',
  'databaseurl',
  'database_url',
  'nonce',
]);

const SECRET_STRING_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\b(?:gsk|sk|lsv2)_[A-Za-z0-9_-]{8,}\b/g,
  /\bAIza[0-9A-Za-z_-]{16,}\b/g,
  /\bvajra_[a-f0-9]{16}_[A-Za-z0-9_-]{16,}\b/g,
  /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
  /\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b/g,
  /\b(?:\+91[ -]?)?[6-9][0-9]{9}\b/g,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
];

export type TelemetryPrimitive = string | number | boolean;

function scrubTelemetryString(value: string): string {
  let out = value;
  for (const pattern of SECRET_STRING_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, '[REDACTED]');
  }
  return out;
}

/**
 * Removes sensitive keys and scrubs raw PII/secret patterns from any telemetry
 * attribute map before export to OpenTelemetry, Sentry, or in-memory buffers.
 */
export function scrubTelemetryAttributes(
  raw: Readonly<Record<string, unknown>>,
): Record<string, TelemetryPrimitive> {
  const out: Record<string, TelemetryPrimitive> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (SENSITIVE_ATTR_KEYS.has(key.toLowerCase())) {
      out[key] = '[REDACTED]';
      continue;
    }
    if (typeof value === 'string') {
      out[key] = scrubTelemetryString(value);
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      out[key] = value;
    } else if (typeof value === 'boolean') {
      out[key] = value;
    } else if (value !== null && value !== undefined) {
      out[key] = scrubTelemetryString(JSON.stringify(value));
    }
  }
  return out;
}

export interface RecordedSpan {
  readonly name: string;
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId: string | null;
  readonly startedAt: string;
  readonly durationMs: number;
  readonly status: 'ok' | 'error';
  readonly attributes: Readonly<Record<string, TelemetryPrimitive>>;
}

export interface OperationalMetricsSnapshot {
  readonly requestsTotal: number;
  readonly errorsTotal: number;
  readonly providerFailuresTotal: number;
  readonly routeFastPathTotal: number;
  readonly routeAgenticTotal: number;
  readonly blocksTotal: number;
  readonly approvalsTotal: number;
  readonly redactionsTotal: number;
  readonly tokensTotal: number;
  readonly lastLatencyMs: number;
  readonly requestLatenciesMs: readonly number[];
}

export interface TelemetryRecorder {
  recordSpan(input: {
    readonly name: string;
    readonly traceId: string;
    readonly spanId: string;
    readonly parentSpanId?: string | null | undefined;
    readonly durationMs: number;
    readonly status: 'ok' | 'error';
    readonly attributes: Readonly<Record<string, unknown>>;
  }): RecordedSpan;
  recordRequestMetric(input: {
    readonly httpStatus: number;
    readonly route?: string | undefined;
    readonly decision?: string | undefined;
    readonly redacted?: boolean | undefined;
    readonly providerFailed?: boolean | undefined;
    readonly tokensUsed?: number | undefined;
    readonly durationMs: number;
  }): void;
  getSpans(): readonly RecordedSpan[];
  getMetrics(): OperationalMetricsSnapshot;
  formatPrometheusMetrics(): string;
  flushOtlp?(): Promise<void>;
}

/**
 * Creates a privacy-scrubbed OpenTelemetry-compatible span & metrics recorder.
 * Buffers scrubbed spans in memory for tests/diagnostics and optionally ships
 * OTLP/HTTP JSON payloads when `otlpEndpoint` is configured.
 */
export function createTelemetryRecorder(options?: {
  readonly serviceName?: string | undefined;
  readonly otlpEndpoint?: string | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}): TelemetryRecorder {
  const serviceName = options?.serviceName ?? 'vajra-sentinel';
  const fetchFn = options?.fetchImpl ?? fetch;
  const spans: RecordedSpan[] = [];
  const pendingExport: RecordedSpan[] = [];
  const latencies: number[] = [];

  let requestsTotal = 0;
  let errorsTotal = 0;
  let providerFailuresTotal = 0;
  let routeFastPathTotal = 0;
  let routeAgenticTotal = 0;
  let blocksTotal = 0;
  let approvalsTotal = 0;
  let redactionsTotal = 0;
  let tokensTotal = 0;
  let lastLatencyMs = 0;

  return {
    recordSpan(input): RecordedSpan {
      const span: RecordedSpan = {
        name: input.name,
        traceId: input.traceId,
        spanId: input.spanId,
        parentSpanId: input.parentSpanId ?? null,
        startedAt: new Date().toISOString(),
        durationMs: Math.round(input.durationMs * 100) / 100,
        status: input.status,
        attributes: scrubTelemetryAttributes({
          'service.name': serviceName,
          ...input.attributes,
        }),
      };
      if (spans.length < 500) {
        spans.push(span);
      }
      if (options?.otlpEndpoint !== undefined) {
        pendingExport.push(span);
      }
      return span;
    },

    recordRequestMetric(input): void {
      requestsTotal += 1;
      lastLatencyMs = Math.round(input.durationMs * 100) / 100;
      if (latencies.length < 500) {
        latencies.push(lastLatencyMs);
      }
      if (input.httpStatus >= 500) errorsTotal += 1;
      if (input.providerFailed === true) providerFailuresTotal += 1;
      if (input.route === 'deterministic_fast_path') routeFastPathTotal += 1;
      if (input.route === 'agentic_analysis') routeAgenticTotal += 1;
      if (input.decision === 'BLOCK') blocksTotal += 1;
      if (input.decision === 'REQUIRE_HUMAN_APPROVAL') approvalsTotal += 1;
      if (input.redacted === true) redactionsTotal += 1;
      if (input.tokensUsed !== undefined && input.tokensUsed > 0) {
        tokensTotal += input.tokensUsed;
      }
    },

    getSpans(): readonly RecordedSpan[] {
      return [...spans];
    },

    getMetrics(): OperationalMetricsSnapshot {
      return {
        requestsTotal,
        errorsTotal,
        providerFailuresTotal,
        routeFastPathTotal,
        routeAgenticTotal,
        blocksTotal,
        approvalsTotal,
        redactionsTotal,
        tokensTotal,
        lastLatencyMs,
        requestLatenciesMs: [...latencies],
      };
    },

    formatPrometheusMetrics(): string {
      return [
        '# HELP vajra_requests_total Total HTTP requests handled by Sentinel.',
        '# TYPE vajra_requests_total counter',
        `vajra_requests_total ${String(requestsTotal)}`,
        '# HELP vajra_errors_total Total 5xx responses.',
        '# TYPE vajra_errors_total counter',
        `vajra_errors_total ${String(errorsTotal)}`,
        '# HELP vajra_provider_failures_total Total downstream LLM provider failures.',
        '# TYPE vajra_provider_failures_total counter',
        `vajra_provider_failures_total ${String(providerFailuresTotal)}`,
        '# HELP vajra_route_fast_path_total Requests handled on deterministic fast path.',
        '# TYPE vajra_route_fast_path_total counter',
        `vajra_route_fast_path_total ${String(routeFastPathTotal)}`,
        '# HELP vajra_route_agentic_total Requests routed to Cortex agentic analysis.',
        '# TYPE vajra_route_agentic_total counter',
        `vajra_route_agentic_total ${String(routeAgenticTotal)}`,
        '# HELP vajra_blocks_total Requests blocked by Warden policy.',
        '# TYPE vajra_blocks_total counter',
        `vajra_blocks_total ${String(blocksTotal)}`,
        '# HELP vajra_approvals_total Requests escalated to human approval.',
        '# TYPE vajra_approvals_total counter',
        `vajra_approvals_total ${String(approvalsTotal)}`,
        '# HELP vajra_redactions_total Requests redacted before provider egress.',
        '# TYPE vajra_redactions_total counter',
        `vajra_redactions_total ${String(redactionsTotal)}`,
        '# HELP vajra_tokens_total Total LLM tokens reported by providers.',
        '# TYPE vajra_tokens_total counter',
        `vajra_tokens_total ${String(tokensTotal)}`,
        '# HELP vajra_last_request_duration_ms Duration of the most recent request in ms.',
        '# TYPE vajra_last_request_duration_ms gauge',
        `vajra_last_request_duration_ms ${String(lastLatencyMs)}`,
        '',
      ].join('\n');
    },

    async flushOtlp(): Promise<void> {
      if (options?.otlpEndpoint === undefined || pendingExport.length === 0) {
        return;
      }
      const batch = pendingExport.splice(0, pendingExport.length);
      const endpoint = `${options.otlpEndpoint.replace(/\/+$/, '')}/v1/traces`;
      await fetchFn(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          resourceSpans: [
            {
              resource: {
                attributes: [{ key: 'service.name', value: { stringValue: serviceName } }],
              },
              scopeSpans: [
                {
                  scope: { name: 'vajra-telemetry', version: '1.0.0' },
                  spans: batch.map((s) => ({
                    traceId: s.traceId,
                    spanId: s.spanId,
                    ...(s.parentSpanId !== null ? { parentSpanId: s.parentSpanId } : {}),
                    name: s.name,
                    attributes: Object.entries(s.attributes).map(([key, value]) => ({
                      key,
                      value:
                        typeof value === 'boolean'
                          ? { boolValue: value }
                          : typeof value === 'number'
                            ? { doubleValue: value }
                            : { stringValue: value },
                    })),
                  })),
                },
              ],
            },
          ],
        }),
      });
    },
  };
}

export interface ScrubbedErrorEvent {
  readonly eventId: string;
  readonly timestamp: string;
  readonly level: 'error' | 'fatal' | 'warning';
  readonly errorName: string;
  readonly message: string;
  readonly tags: Readonly<Record<string, TelemetryPrimitive>>;
}

export interface ErrorReporter {
  captureException(err: unknown, tags?: Readonly<Record<string, unknown>>): ScrubbedErrorEvent;
  getEvents(): readonly ScrubbedErrorEvent[];
}

/**
 * Scrubbed Sentry-compatible error reporter seam.
 * Strips raw PII, API keys, tokens, and secrets BEFORE storing or transmitting errors.
 * When `dsn` is configured, dispatches asynchronously to the caller-supplied transport;
 * never echoes DSNs or credentials.
 */
export function createScrubbedSentryReporter(options?: {
  readonly dsn?: string | undefined;
  readonly onEvent?: ((event: ScrubbedErrorEvent) => void) | undefined;
}): ErrorReporter {
  const events: ScrubbedErrorEvent[] = [];
  return {
    captureException(err: unknown, tags?: Readonly<Record<string, unknown>>): ScrubbedErrorEvent {
      const errorName = err instanceof Error ? err.name : 'UnknownError';
      const rawMessage = err instanceof Error ? err.message : String(err);
      const event: ScrubbedErrorEvent = {
        eventId: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        level: 'error',
        errorName: scrubTelemetryString(errorName),
        message: scrubTelemetryString(rawMessage),
        tags: scrubTelemetryAttributes({
          sentryConfigured: options?.dsn !== undefined,
          ...(tags ?? {}),
        }),
      };
      if (events.length < 200) {
        events.push(event);
      }
      options?.onEvent?.(event);
      return event;
    },
    getEvents(): readonly ScrubbedErrorEvent[] {
      return [...events];
    },
  };
}
