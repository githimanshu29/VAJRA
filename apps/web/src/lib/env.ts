export interface SentinelConfiguredEnv {
  readonly configured: true;
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly envLabel: string;
}

export interface SentinelUnconfiguredEnv {
  readonly configured: false;
  readonly baseUrl: string;
  readonly envLabel: string;
  readonly reason: string;
}

export type SentinelEnv = SentinelConfiguredEnv | SentinelUnconfiguredEnv;

const DEFAULT_BASE_URL = 'http://127.0.0.1:3000';

/**
 * Reads server-only Sentinel connection settings for Next.js BFF Route Handlers.
 * Never throws on missing API keys so the console can render honest setup guidance
 * instead of failing SSR, and never returns or logs the secret key.
 */
export function getSentinelEnv(): SentinelEnv {
  const rawBase = process.env['SENTINEL_BASE_URL']?.trim();
  const baseUrl = (rawBase && rawBase.length > 0 ? rawBase : DEFAULT_BASE_URL).replace(/\/+$/, '');
  const apiKey = process.env['VAJRA_API_KEY']?.trim();
  const envLabel = (process.env['VAJRA_ENV'] ?? process.env['NODE_ENV']).toUpperCase();

  if (!apiKey || apiKey === 'CHANGE_ME') {
    return {
      configured: false,
      baseUrl,
      envLabel,
      reason: 'Set VAJRA_API_KEY in apps/web/.env.local to authenticate server-side BFF calls.',
    };
  }

  return {
    configured: true,
    baseUrl,
    apiKey,
    envLabel,
  };
}
