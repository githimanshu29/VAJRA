export interface ParsedPrometheusMetrics {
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
}

const DEFAULT_METRICS: ParsedPrometheusMetrics = {
  requestsTotal: 0,
  errorsTotal: 0,
  providerFailuresTotal: 0,
  routeFastPathTotal: 0,
  routeAgenticTotal: 0,
  blocksTotal: 0,
  approvalsTotal: 0,
  redactionsTotal: 0,
  tokensTotal: 0,
  lastRequestDurationMs: 0,
};

export function parsePrometheusMetrics(text: string): ParsedPrometheusMetrics {
  const values = new Map<string, number>();

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    const key = parts[0];
    const numStr = parts[1];
    if (!key || !numStr) continue;
    const parsed = Number(numStr);
    if (Number.isFinite(parsed)) {
      values.set(key, parsed);
    }
  }

  return {
    requestsTotal: values.get('vajra_requests_total') ?? DEFAULT_METRICS.requestsTotal,
    errorsTotal: values.get('vajra_errors_total') ?? DEFAULT_METRICS.errorsTotal,
    providerFailuresTotal:
      values.get('vajra_provider_failures_total') ?? DEFAULT_METRICS.providerFailuresTotal,
    routeFastPathTotal:
      values.get('vajra_route_fast_path_total') ?? DEFAULT_METRICS.routeFastPathTotal,
    routeAgenticTotal: values.get('vajra_route_agentic_total') ?? DEFAULT_METRICS.routeAgenticTotal,
    blocksTotal: values.get('vajra_blocks_total') ?? DEFAULT_METRICS.blocksTotal,
    approvalsTotal: values.get('vajra_approvals_total') ?? DEFAULT_METRICS.approvalsTotal,
    redactionsTotal: values.get('vajra_redactions_total') ?? DEFAULT_METRICS.redactionsTotal,
    tokensTotal: values.get('vajra_tokens_total') ?? DEFAULT_METRICS.tokensTotal,
    lastRequestDurationMs:
      values.get('vajra_last_request_duration_ms') ?? DEFAULT_METRICS.lastRequestDurationMs,
  };
}
