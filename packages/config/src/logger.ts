import { pino, type DestinationStream, type Logger, type LoggerOptions } from 'pino';
import type { LogLevel } from './env.js';

/**
 * Redaction paths enforced on every VAJRA structured logger.
 * Raw prompts, PII, authorization headers, API keys, and token mappings
 * must never enter logs or telemetry.
 */
export const DEFAULT_LOG_REDACT_PATHS: readonly string[] = [
  'authorization',
  'apiKey',
  'approvalToken',
  'privateKey',
  'privateKeyPem',
  'keyHash',
  'nonce',
  'nonceHash',
  '["x-api-key"]',
  '["x-vajra-approval-token"]',
  'messages',
  'prompt',
  'content',
  'rawPii',
  'token',
  'password',
  'secret',
  'databaseUrl',
  'DATABASE_URL',
  'MIGRATION_DATABASE_URL',
  'ADMIN_DATABASE_URL',
  'GROQ_API_KEY',
  'GEMINI_API_KEY',
  'CORTEX_LLM_API_KEY',
  'LANGSMITH_API_KEY',
  'PRINCIPAL_REF_SECRET',
  'APPROVAL_PRIVATE_KEY_PEM',
  'APPROVAL_PUBLIC_KEYS_JSON',
  'LEDGER_PUBLIC_KEYS_JSON',
  'SENTRY_DSN',
  '*.authorization',
  '*.apiKey',
  '*.approvalToken',
  '*.privateKey',
  '*.privateKeyPem',
  '*.keyHash',
  '*.nonce',
  '*.nonceHash',
  '*.messages',
  '*.prompt',
  '*.content',
  '*.rawPii',
  '*.token',
  '*.password',
  '*.secret',
  'req.headers.authorization',
  'req.headers["x-api-key"]',
  'req.headers["x-vajra-approval-token"]',
  'req.body',
  'res.body',
];

export interface CreateLoggerOptions {
  readonly level?: LogLevel | undefined;
  readonly service?: string | undefined;
  readonly destination?: DestinationStream | undefined;
}

export function createLogger(options: CreateLoggerOptions = {}): Logger {
  const loggerOptions: LoggerOptions = {
    level: options.level ?? 'info',
    base: {
      service: options.service ?? 'vajra',
    },
    redact: {
      paths: [...DEFAULT_LOG_REDACT_PATHS],
      censor: '[REDACTED]',
    },
    timestamp: pino.stdTimeFunctions.isoTime,
  };

  if (options.destination !== undefined) {
    return pino(loggerOptions, options.destination);
  }
  return pino(loggerOptions);
}
