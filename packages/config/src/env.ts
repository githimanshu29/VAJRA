import { z } from 'zod';

export const nodeEnvSchema = z.enum(['development', 'test', 'production']);
export type NodeEnv = z.infer<typeof nodeEnvSchema>;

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
  PORT: z.coerce.number().int().min(1).max(65_535).default(3000),
  HOST: z.string().min(1).default('127.0.0.1'),
  LOG_LEVEL: logLevelSchema.default('info'),
  REQUEST_BODY_LIMIT: z
    .string()
    .regex(/^\d+(?:b|kb|mb)$/i, { error: 'Must be a byte size such as 100kb or 1mb' })
    .default('100kb'),
  TRUST_PROXY: trustProxySchema,
  DATABASE_URL: z.string().min(1).optional(),
  MIGRATION_DATABASE_URL: z.string().min(1).optional(),
  ADMIN_DATABASE_URL: z.string().min(1).optional(),
  DB_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(1).max(100_000).default(120),
  RATE_LIMIT_TENANT_MAX_REQUESTS: z.coerce.number().int().min(1).max(100_000).default(120),
  RATE_LIMIT_API_KEY_MAX_REQUESTS: z.coerce.number().int().min(1).max(100_000).default(60),
  MAX_CONCURRENT_REQUESTS: z.coerce.number().int().min(1).max(10_000).default(64),
  // Opt-in short-TTL verified API key cache (0 = disabled for instant revocation).
  AUTH_CACHE_TTL_MS: z.coerce.number().int().min(0).max(300_000).default(0),
  AUTH_CACHE_MAX_ENTRIES: z.coerce.number().int().min(1).max(100_000).default(10_000),
  // Optional >=32-byte secret for keying tenant-scoped HMAC-SHA256 data_principal_ref pseudonyms.
  PRINCIPAL_REF_SECRET: z.string().min(32).optional(),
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
