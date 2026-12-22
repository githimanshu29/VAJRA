import { createVajraClient, VajraApiError, type VajraClient } from '@vajra/sdk';
import { NextResponse } from 'next/server';
import { getSentinelEnv } from './env';

export const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, max-age=0',
  'X-Content-Type-Options': 'nosniff',
} as const;

export function jsonNoStore(data: unknown, status = 200): NextResponse {
  return NextResponse.json(data, { status, headers: NO_STORE_HEADERS });
}

export function bffError(
  status: number,
  code: string,
  message: string,
  requestId: string | null = null,
): NextResponse {
  return jsonNoStore(
    {
      error: {
        code,
        message,
        requestId,
      },
    },
    status,
  );
}

export function requireSentinelClient():
  | {
      readonly ok: true;
      readonly client: VajraClient;
      readonly baseUrl: string;
      readonly apiKey: string;
    }
  | { readonly ok: false; readonly response: NextResponse } {
  const env = getSentinelEnv();
  if (!env.configured) {
    return {
      ok: false,
      response: bffError(503, 'bff_unconfigured', env.reason),
    };
  }

  return {
    ok: true,
    client: createVajraClient({
      baseUrl: env.baseUrl,
      apiKey: env.apiKey,
      timeoutMs: 25_000,
    }),
    baseUrl: env.baseUrl,
    apiKey: env.apiKey,
  };
}

export async function sentinelAuthorizedFetch(
  path: string,
  init?: {
    readonly method?: 'GET' | 'POST';
    readonly body?: unknown;
    readonly headers?: Readonly<Record<string, string | undefined>>;
    readonly timeoutMs?: number;
  },
): Promise<{ ok: true; response: Response } | { ok: false; response: NextResponse }> {
  const env = getSentinelEnv();
  if (!env.configured) {
    return { ok: false, response: bffError(503, 'bff_unconfigured', env.reason) };
  }

  const headers: Record<string, string> = {
    authorization: `Bearer ${env.apiKey}`,
  };
  if (init?.body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  if (init?.headers) {
    for (const [k, v] of Object.entries(init.headers)) {
      if (v !== undefined) headers[k] = v;
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, init?.timeoutMs ?? 25_000);

  try {
    const response = await fetch(`${env.baseUrl}${path}`, {
      method: init?.method ?? 'GET',
      headers,
      cache: 'no-store',
      ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
      signal: controller.signal,
    });
    return { ok: true, response };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return {
      ok: false,
      response: bffError(
        503,
        isAbort ? 'sentinel_timeout' : 'sentinel_unreachable',
        isAbort
          ? 'Sentinel gateway timed out before responding.'
          : `Could not reach Sentinel gateway at ${env.baseUrl}. Start @vajra/api and retry.`,
      ),
    };
  } finally {
    clearTimeout(timer);
  }
}

export function handleBffUnknownError(err: unknown): NextResponse {
  if (err instanceof VajraApiError) {
    return bffError(err.statusCode, err.code, err.message, err.requestId);
  }
  if (err instanceof Error && err.name === 'AbortError') {
    return bffError(504, 'sentinel_timeout', 'Sentinel gateway timed out before responding.');
  }
  return bffError(
    503,
    'sentinel_unreachable',
    'Could not complete request against Sentinel gateway. Verify @vajra/api is running.',
  );
}
