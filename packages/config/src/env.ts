import { z } from 'zod';

export const nodeEnvSchema = z.enum(['development', 'test', 'production']);
export type NodeEnv = z.infer<typeof nodeEnvSchema>;

export const vajraEnvSchema = z.enum(['development', 'test', 'staging', 'production']);
export type VajraEnv = z.infer<typeof vajraEnvSchema>;

export class UnsafeTestModeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsafeTestModeError';
  }
}

/**
 * Central fail-closed guard for unauthenticated test-only execution modes.
 * Unauthenticated access is permitted ONLY when BOTH `VAJRA_ENV === 'test'`
 * AND `NODE_ENV === 'test'`. Missing, misspelled, development, staging, or
 * production values are unconditionally rejected.
 */
export function assertTestBypassAllowed(
  vajraEnv: string | undefined,
  nodeEnv: string | undefined,
): void {
  const parsedVajraEnv = vajraEnvSchema.safeParse(vajraEnv);
  if (!parsedVajraEnv.success) {
    throw new UnsafeTestModeError(
      'Unauthenticated test bypass requires VAJRA_ENV="test" and NODE_ENV="test" (VAJRA_ENV missing or invalid).',
    );
  }
  const parsedNodeEnv = nodeEnvSchema.safeParse(nodeEnv);
  if (!parsedNodeEnv.success) {
    throw new UnsafeTestModeError(
      'Unauthenticated test bypass requires VAJRA_ENV="test" and NODE_ENV="test" (NODE_ENV missing or invalid).',
    );
  }
  if (parsedVajraEnv.data !== 'test' || parsedNodeEnv.data !== 'test') {
    throw new UnsafeTestModeError(
      `Unauthenticated test bypass forbidden when VAJRA_ENV="${parsedVajraEnv.data}" and NODE_ENV="${parsedNodeEnv.data}".`,
    );
  }
}

export const logLevelSchema = z.enum([
  'fatal',
  'error',
  'warn',
  'info',
  'debug',
  'trace',
  'silent',
]);
export type LogLevel = z.infer<typeof logLevelSchema>;

export const trustProxySchema = z
  .string()
  .default('false')
  .transform((raw, ctx): boolean | number => {
    const normalized = raw.trim().toLowerCase();
    if (normalized === 'false' || normalized === '0' || normalized === '') {
      return false;
    }
    if (normalized === 'true') {
      return true;
    }
    if (/^\d+$/.test(normalized)) {
      const hops = Number(normalized);
      if (Number.isSafeInteger(hops) && hops >= 1 && hops <= 16) {
        return hops;
      }
    }
    ctx.addIssue({
      code: 'custom',
      message: 'Must be "true", "false", or an integer hop count between 1 and 16',
    });
    return z.NEVER;
  });

export const envSchema = z.object({
  NODE_ENV: nodeEnvSchema.default('development'),
  VAJRA_ENV: vajraEnvSchema.optional(),
  PORT: z.coerce.number().int().min(1).max(65_535).default(3000),
  HOST: z.string().min(1).default('127.0.0.1'),
  LOG_LEVEL: logLevelSchema.default('info'),
  REQUEST_BODY_LIMIT: z
    .string()
    .regex(/^\d+(?:b|kb|mb)$/i, { error: 'Must be a byte size such as 100kb or 1mb' })
    .default('100kb'),
  TRUST_PROXY: trustProxySchema,
  DATABASE_URL: z.string().min(1).optional(),
  WORKER_DATABASE_URL: z.string().min(1).optional(),
  WORKER_TENANT_IDS: z.string().optional(),
  WORKER_OUTBOX_POLL_INTERVAL_MS: z.coerce.number().int().min(100).max(300_000).default(2_000),
  WORKER_ANCHOR_INTERVAL_MS: z.coerce.number().int().min(1_000).max(86_400_000).default(60_000),
  WORKER_ANCHOR_DIR: z.string().min(1).optional(),
  WORKER_LEDGER_SIGNING_KEY_ID: z.string().min(1).max(64).optional(),
  WORKER_LEDGER_PRIVATE_KEY_PEM: z.string().min(1).optional(),
  MIGRATION_DATABASE_URL: z.string().min(1).optional(),
  ADMIN_DATABASE_URL: z.string().min(1).optional(),
  // Optional least-privilege `governance_admin` DB URL for PUT /v1/admin/* policy mutations.
  GOVERNANCE_ADMIN_DATABASE_URL: z.string().min(1).optional(),
  DB_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(1).max(100_000).default(120),
  RATE_LIMIT_TENANT_MAX_REQUESTS: z.coerce.number().int().min(1).max(100_000).default(120),
  RATE_LIMIT_API_KEY_MAX_REQUESTS: z.coerce.number().int().min(1).max(100_000).default(60),
  MAX_CONCURRENT_REQUESTS: z.coerce.number().int().min(1).max(10_000).default(64),
  MAX_INSPECTION_CHARS: z.coerce.number().int().min(1_000).max(1_000_000).default(120_000),
  PII_WORKER_POOL_SIZE: z.coerce.number().int().min(1).max(16).default(2),
  PII_WORKER_QUEUE_SIZE: z.coerce.number().int().min(1).max(256).default(32),
  PII_WORKER_TIMEOUT_MS: z.coerce.number().int().min(50).max(10_000).default(1_000),
  // Opt-in short-TTL verified API key cache (0 = disabled for instant revocation).
  AUTH_CACHE_TTL_MS: z.coerce.number().int().min(0).max(300_000).default(0),
  AUTH_CACHE_MAX_ENTRIES: z.coerce.number().int().min(1).max(100_000).default(10_000),
  // Optional >=32-byte secret for keying tenant-scoped HMAC-SHA256 data_principal_ref pseudonyms.
  PRINCIPAL_REF_SECRET: z.string().min(32).optional(),
  // Optional vendor-independent live LLM adapter config for Cortex (never committed).
  CORTEX_MODE: z.enum(['local', 'live']).default('local'),
  CORTEX_LLM_BASE_URL: z.url().optional(),
  CORTEX_LLM_API_KEY: z.string().min(1).optional(),
  CORTEX_LLM_MODEL: z.string().min(1).optional(),
  CORTEX_LLM_PROMPT_VERSION: z.string().min(1).optional(),
  CORTEX_MAX_MODEL_CALLS: z.coerce.number().int().min(4).max(64).default(8),
  CORTEX_MAX_RETRIES: z.coerce.number().int().min(0).max(3).default(1),
  CORTEX_MAX_TOKENS: z.coerce.number().int().min(64).max(32768).default(4096),
  CORTEX_MAX_WALL_CLOCK_MS: z.coerce.number().int().min(50).max(30000).default(5000),
  CORTEX_MAX_COST_USD: z.coerce.number().nonnegative().optional(),
  CORTEX_LLM_TIMEOUT_MS: z.coerce.number().int().min(100).max(60_000).optional(),
  CORTEX_LLM_INPUT_COST_PER_1K: z.coerce.number().min(0).optional(),
  CORTEX_LLM_OUTPUT_COST_PER_1K: z.coerce.number().min(0).optional(),
  // Multi-provider Groq + Gemini configuration (free-tier friendly failover + UI selection).
  GROQ_API_KEY: z.string().min(1).optional(),
  GROQ_BASE_URL: z.url().default('https://api.groq.com/openai/v1'),
  GROQ_MODEL: z.string().min(1).default('qwen/qwen3.8-27b'),
  GEMINI_API_KEY: z.string().min(1).optional(),
  GEMINI_BASE_URL: z.url().default('https://generativelanguage.googleapis.com/v1beta/openai/'),
  GEMINI_MODEL: z.string().min(1).default('gemini-2.5-flash'),
  GROQ_MAX_RPM: z.coerce.number().int().min(1).max(1000000).optional(),
  GEMINI_MAX_RPM: z.coerce.number().int().min(1).max(1000000).optional(),
  LLM_DEFAULT_PROVIDER: z.enum(['auto', 'groq', 'gemini']).default('auto'),
  LLM_PROVIDER_TIMEOUT_MS: z.coerce.number().int().min(1_000).max(60_000).default(15_000),
  LLM_FAILOVER_COOLDOWN_MS: z.coerce.number().int().min(0).max(600_000).default(60_000),
  LANGSMITH_API_KEY: z.string().min(1).optional(),
  LANGSMITH_PROJECT: z.string().min(1).optional(),
  // Optional Ed25519 approval token signing & verification keys (ADR-0006, separate domain).
  APPROVAL_SIGNING_KEY_ID: z.string().min(1).max(64).optional(),
  APPROVAL_PRIVATE_KEY_PEM: z.string().min(1).optional(),
  APPROVAL_PUBLIC_KEYS_JSON: z.string().min(2).optional(),
  // Phase 6 Observability & external Ledger verification public keys (private keys stay outside DB/API).
  OTEL_EXPORTER_OTLP_ENDPOINT: z.url().optional(),
  OTEL_SERVICE_NAME: z.string().min(1).default('vajra-sentinel'),
  SENTRY_DSN: z.url().optional(),
  LEDGER_S3_BUCKET: z
    .string()
    .regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/)
    .optional(),
  LEDGER_S3_REGION: z
    .string()
    .regex(/^[a-z0-9-]{3,64}$/)
    .optional(),
  LEDGER_S3_OWNER: z
    .string()
    .regex(/^\d{12}$/)
    .optional(),
  LEDGER_S3_RETENTION_DAYS: z.coerce.number().int().min(1).max(36500).optional(),
  LEDGER_PUBLIC_KEYS_JSON: z.string().min(2).optional(),
});

export type AppEnv = z.infer<typeof envSchema>;

export class ConfigValidationError extends Error {
  public readonly invalidKeys: readonly string[];

  constructor(invalidKeys: readonly string[]) {
    // Only report key names — never echo secret values in error messages.
    super(`Invalid environment configuration for keys: ${invalidKeys.join(', ')}`);
    this.name = 'ConfigValidationError';
    this.invalidKeys = invalidKeys;
  }
}

export function loadEnv(rawEnv: Record<string, string | undefined> = process.env): AppEnv {
  const parsed = envSchema.safeParse(rawEnv);
  if (!parsed.success) {
    const keys = [...new Set(parsed.error.issues.map((issue) => issue.path.map(String).join('.')))];
    throw new ConfigValidationError(keys);
  }
  return parsed.data;
}

export function ledgerStorage(env: AppEnv) {
  const {
    LEDGER_S3_BUCKET: bucket,
    LEDGER_S3_REGION: region,
    LEDGER_S3_OWNER: owner,
    LEDGER_S3_RETENTION_DAYS: retentionDays,
  } = env;
  if (!bucket && !region && !owner && !retentionDays) return undefined;
  if (!bucket || !region || !owner || !retentionDays)
    throw new Error('Set all four LEDGER_S3 settings together.');
  return { bucket, region, owner, retentionDays };
}
