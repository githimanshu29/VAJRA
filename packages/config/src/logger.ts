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
  '["x-api-key"]',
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
  '*.authorization',
  '*.apiKey',
  '*.messages',
  '*.prompt',
  '*.content',
  '*.rawPii',
  '*.token',
  '*.password',
  '*.secret',
  'req.headers.authorization',
  'req.headers["x-api-key"]',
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
