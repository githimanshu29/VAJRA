import { inspectText } from '@vajra/pii-engine';

const SENSITIVE_KEY_PATTERN =
  /prompt|content|message|authorization|api[-_]?key|secret|password|token|private[-_]?key|cookie|\bdek\b|\bkek\b|raw/i;

const PEM_PATTERN = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/g;
const VAJRA_KEY_PATTERN = /\bvajra_[A-Za-z0-9_-]{8,}\b/g;
const LANGSMITH_KEY_PATTERN = /\blsv2_[A-Za-z0-9_-]{6,}\b/g;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi;
const JWS_PATTERN = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g;
const UUID_EXACT_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function scrubString(raw: string): string {
  if (UUID_EXACT_PATTERN.test(raw)) {
    return raw;
  }
  let scrubbed = raw
    .replace(PEM_PATTERN, '[REDACTED_PEM]')
    .replace(BEARER_PATTERN, 'Bearer [REDACTED_TOKEN]')
    .replace(VAJRA_KEY_PATTERN, '[REDACTED_API_KEY]')
    .replace(LANGSMITH_KEY_PATTERN, '[REDACTED_API_KEY]')
    .replace(JWS_PATTERN, '[REDACTED_JWS]');

  const inspection = inspectText(scrubbed);
  if (inspection.findings.length === 0) {
    return scrubbed;
  }

  // Replace highest-offset spans first so earlier UTF-16 indices remain valid.
  const ordered = [...inspection.findings].sort((a, b) => b.start - a.start);
  for (const finding of ordered) {
    if (finding.start < 0 || finding.end > scrubbed.length || finding.end <= finding.start) {
      continue;
    }
    scrubbed = `${scrubbed.slice(0, finding.start)}[REDACTED_${finding.entityType}]${scrubbed.slice(finding.end)}`;
  }
  return scrubbed;
}

function scrubRecursive(value: unknown, seen: WeakSet<object>, depth: number): unknown {
  if (depth > 16) {
    return '[TRUNCATED_DEPTH]';
  }
  if (typeof value === 'string') {
    return scrubString(value);
  }
  if (
    value === null ||
    value === undefined ||
    typeof value === 'number' ||
    typeof value === 'boolean'
  ) {
    return value;
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (typeof value !== 'object') {
    return '[UNSERIALIZABLE]';
  }
  if (seen.has(value)) {
    return '[CIRCULAR]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => scrubRecursive(item, seen, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    // Only bounded numeric usage counters are safe. Token strings always stay redacted.
    if (
      ['tokensUsed', 'inputTokens', 'outputTokens'].includes(key) &&
      typeof item === 'number' &&
      Number.isSafeInteger(item) &&
      item >= 0 &&
      item <= 10_000_000
    ) {
      out[key] = item;
    } else if (SENSITIVE_KEY_PATTERN.test(key)) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = scrubRecursive(item, seen, depth + 1);
    }
  }
  return out;
}

/**
 * Recursively redacts sensitive field names, bearer/API keys, JWS approval tokens,
 * PEM blocks, and detected PII spans before any telemetry leaves process memory.
 */
export function scrubTracePayload(value: unknown): unknown {
  return scrubRecursive(value, new WeakSet<object>(), 0);
}

export interface CortexTraceRunEvent {
  readonly runName: string;
  readonly threadId: string;
  readonly inputs: Record<string, unknown>;
  readonly outputs: Record<string, unknown>;
  readonly durationMs: number;
  readonly metadata: Record<string, unknown>;
}

export interface CortexTracer {
  recordRun(event: CortexTraceRunEvent): Promise<void>;
}

export interface BufferedCortexTracer extends CortexTracer {
  getEvents(): readonly CortexTraceRunEvent[];
  clear(): void;
}

function sanitizeEvent(event: CortexTraceRunEvent): CortexTraceRunEvent {
  return {
    runName: scrubString(event.runName),
    threadId: scrubString(event.threadId),
    inputs: scrubTracePayload(event.inputs) as Record<string, unknown>,
    outputs: scrubTracePayload(event.outputs) as Record<string, unknown>,
    durationMs: event.durationMs,
    metadata: scrubTracePayload(event.metadata) as Record<string, unknown>,
  };
}

/**
 * In-memory scrubbed trace collector for tests, ablations, and local audits.
 */
export function createBufferedCortexTracer(): BufferedCortexTracer {
  const events: CortexTraceRunEvent[] = [];
  return {
    recordRun(event: CortexTraceRunEvent): Promise<void> {
      events.push(sanitizeEvent(event));
      return Promise.resolve();
    },
    getEvents(): readonly CortexTraceRunEvent[] {
      return [...events];
    },
    clear(): void {
      events.length = 0;
    },
  };
}

export interface CreateLangSmithTracerOptions {
  readonly endpoint?: string | undefined;
  readonly apiKey: string;
  readonly projectName: string;
  readonly fetchImpl?: typeof fetch | undefined;
}

/**
 * Opt-in LangSmith-compatible HTTP run tracer.
 * Always scrubs payloads BEFORE serialization and never throws on transport errors
 * so tracing outages cannot destabilize or bypass Warden enforcement.
 */
export function createLangSmithCompatibleTracer(
  options: CreateLangSmithTracerOptions,
): CortexTracer {
  const endpoint = options.endpoint ?? 'https://api.smith.langchain.com/runs';
  const fetchFn = options.fetchImpl ?? fetch;

  return {
    async recordRun(event: CortexTraceRunEvent): Promise<void> {
      const scrubbed = sanitizeEvent(event);
      const startedAt = new Date(Date.now() - Math.max(0, scrubbed.durationMs)).toISOString();
      const endedAt = new Date().toISOString();
      const body = JSON.stringify({
        name: scrubbed.runName,
        run_type: 'chain',
        session_name: options.projectName,
        start_time: startedAt,
        end_time: endedAt,
        inputs: scrubbed.inputs,
        outputs: scrubbed.outputs,
        extra: {
          thread_id: scrubbed.threadId,
          metadata: scrubbed.metadata,
        },
      });

      try {
        const response = await fetchFn(endpoint, {
          signal: AbortSignal.timeout(750),
          redirect: 'error',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-api-key': options.apiKey,
          },
          body,
        });
        await response.body?.cancel();
      } catch {
        // Telemetry failures are intentionally swallowed; enforcement remains deterministic.
      }
    },
  };
}
