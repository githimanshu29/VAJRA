import path from 'node:path';
import { createQuotaFetch } from './providers/quota-fetch.js';
import { createPostgresApiKeyLookupRepository, createVerifiedKeyCache } from '@vajra/auth';
import {
  createLogger,
  createScrubbedSentryReporter,
  createTelemetryRecorder,
  ledgerStorage,
  loadEnv,
} from '@vajra/config';
import {
  createCortexPolicySearch,
  createDeterministicCortexAdapter,
  createLangSmithCompatibleTracer,
  createOpenAiCompatibleCortexAdapter,
  DEFAULT_CORTEX_PROMPT_VERSION,
  type NamedCortexAdapter,
} from '@vajra/cortex';
import {
  createDbPool,
  createPostgresQuotas,
  createPostgresApprovalRepository,
  createPostgresConsentRepository,
  createPostgresDeletionRepository,
  createPostgresGovernanceAdminRepository,
  createPostgresGovernancePolicyReadRepository,
  createPostgresProviderPolicyRepository,
  createPostgresSentinelRepository,
} from '@vajra/database';
import {
  createS3AnchorSink,
  createLedgerRootVerifier,
  createPostgresLedgerRepository,
} from '@vajra/ledger';
import { PiiInspectionPool } from '@vajra/pii-engine';
import { createApp, SERVICE_NAME, SERVICE_VERSION } from './app.js';
import { resolveApprovalKeyConfig } from './approvals-config.js';
import {
  createFailoverLlmProvider,
  createOpenAiCompatibleProvider,
  type NamedLlmProvider,
} from './providers/openai-compatible-provider.js';

function loadDotEnvIfPresent(): void {
  const candidates = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(import.meta.dirname, '../../../.env'),
  ];
  for (const envPath of candidates) {
    try {
      process.loadEnvFile(envPath);
      return;
    } catch (err) {
      if (typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT') {
        continue;
      }
      throw err;
    }
  }
}

loadDotEnvIfPresent();
const env = loadEnv();
const logger = createLogger({
  level: env.LOG_LEVEL,
  service: SERVICE_NAME,
});

const pool =
  env.DATABASE_URL !== undefined
    ? createDbPool({ connectionString: env.DATABASE_URL, max: env.DB_POOL_MAX })
    : undefined;

const governanceAdminPool =
  env.GOVERNANCE_ADMIN_DATABASE_URL !== undefined
    ? createDbPool({ connectionString: env.GOVERNANCE_ADMIN_DATABASE_URL, max: 2 })
    : undefined;

const authCache =
  env.AUTH_CACHE_TTL_MS > 0
    ? createVerifiedKeyCache({
        ttlMs: env.AUTH_CACHE_TTL_MS,
        maxEntries: env.AUTH_CACHE_MAX_ENTRIES,
      })
    : undefined;

const quotas = pool
  ? createPostgresQuotas(pool, {
      windowMs: env.RATE_LIMIT_WINDOW_MS,
      tenantLimit: env.RATE_LIMIT_TENANT_MAX_REQUESTS,
      keyLimit: env.RATE_LIMIT_API_KEY_MAX_REQUESTS,
      providerRpm: { groq: env.GROQ_MAX_RPM, gemini: env.GEMINI_MAX_RPM },
    })
  : undefined;

// Configure Groq + Gemini multi-provider failover (never logs keys).
if (
  env.CORTEX_MODE === 'live' &&
  (env.CORTEX_MAX_COST_USD ?? 0) > 0 &&
  (!env.CORTEX_LLM_INPUT_COST_PER_1K || !env.CORTEX_LLM_OUTPUT_COST_PER_1K)
)
  throw new Error('Set positive Cortex input and output pricing before enabling a cost limit.');
const configuredProviders: NamedLlmProvider[] = [];
const configuredCortexAdapters: NamedCortexAdapter[] = [];

if (env.GROQ_API_KEY !== undefined) {
  configuredProviders.push(
    createOpenAiCompatibleProvider({
      providerId: 'groq',
      fetchImpl: quotas
        ? createQuotaFetch('groq', quotas, env.LLM_FAILOVER_COOLDOWN_MS)
        : undefined,
      baseUrl: env.GROQ_BASE_URL,
      apiKey: env.GROQ_API_KEY,
      defaultModel: env.GROQ_MODEL,
      timeoutMs: env.LLM_PROVIDER_TIMEOUT_MS,
    }),
  );
  configuredCortexAdapters.push({
    id: 'groq',
    adapter: createOpenAiCompatibleCortexAdapter({
      fetchImpl: quotas
        ? createQuotaFetch('groq', quotas, env.LLM_FAILOVER_COOLDOWN_MS)
        : undefined,
      baseUrl: env.GROQ_BASE_URL,
      apiKey: env.GROQ_API_KEY,
      model: env.GROQ_MODEL,
      inputCostPer1kUsd: env.CORTEX_LLM_INPUT_COST_PER_1K || undefined,
      outputCostPer1kUsd: env.CORTEX_LLM_OUTPUT_COST_PER_1K || undefined,
      promptVersion: env.CORTEX_LLM_PROMPT_VERSION ?? DEFAULT_CORTEX_PROMPT_VERSION,
      timeoutMs: env.CORTEX_LLM_TIMEOUT_MS ?? env.LLM_PROVIDER_TIMEOUT_MS,
    }),
  });
}

if (env.GEMINI_API_KEY !== undefined) {
  configuredProviders.push(
    createOpenAiCompatibleProvider({
      providerId: 'gemini',
      fetchImpl: quotas
        ? createQuotaFetch('gemini', quotas, env.LLM_FAILOVER_COOLDOWN_MS)
        : undefined,
      baseUrl: env.GEMINI_BASE_URL,
      apiKey: env.GEMINI_API_KEY,
      defaultModel: env.GEMINI_MODEL,
      timeoutMs: env.LLM_PROVIDER_TIMEOUT_MS,
    }),
  );
  configuredCortexAdapters.push({
    id: 'gemini',
    adapter: createOpenAiCompatibleCortexAdapter({
      fetchImpl: quotas
        ? createQuotaFetch('gemini', quotas, env.LLM_FAILOVER_COOLDOWN_MS)
        : undefined,
      baseUrl: env.GEMINI_BASE_URL,
      apiKey: env.GEMINI_API_KEY,
      model: env.GEMINI_MODEL,
      inputCostPer1kUsd: env.CORTEX_LLM_INPUT_COST_PER_1K || undefined,
      outputCostPer1kUsd: env.CORTEX_LLM_OUTPUT_COST_PER_1K || undefined,
      promptVersion: env.CORTEX_LLM_PROMPT_VERSION ?? DEFAULT_CORTEX_PROMPT_VERSION,
      timeoutMs: env.CORTEX_LLM_TIMEOUT_MS ?? env.LLM_PROVIDER_TIMEOUT_MS,
    }),
  });
}

if (env.CORTEX_MODE === 'live' && configuredCortexAdapters.length === 0)
  throw new Error('Live Cortex requires Groq or Gemini credentials.');
const provider =
  configuredProviders.length > 0
    ? createFailoverLlmProvider({
        providers: configuredProviders,
        defaultProvider: env.LLM_DEFAULT_PROVIDER,
        cooldownMs: env.LLM_FAILOVER_COOLDOWN_MS,
        logger,
      })
    : undefined;

const tracer =
  env.LANGSMITH_API_KEY !== undefined
    ? createLangSmithCompatibleTracer({
        apiKey: env.LANGSMITH_API_KEY,
        projectName: env.LANGSMITH_PROJECT ?? 'vajra-dev',
      })
    : undefined;

const inspectionPool = new PiiInspectionPool({
  size: env.PII_WORKER_POOL_SIZE,
  maxQueueSize: env.PII_WORKER_QUEUE_SIZE,
  taskTimeoutMs: env.PII_WORKER_TIMEOUT_MS,
  maxInspectionChars: env.MAX_INSPECTION_CHARS,
});

const telemetry = createTelemetryRecorder({
  serviceName: env.OTEL_SERVICE_NAME,
  otlpEndpoint: env.OTEL_EXPORTER_OTLP_ENDPOINT,
});
const errorReporter = createScrubbedSentryReporter({
  dsn: env.SENTRY_DSN,
});
const approvalKeys = resolveApprovalKeyConfig(env);
const ledgerRootVerifier =
  env.LEDGER_PUBLIC_KEYS_JSON !== undefined
    ? createLedgerRootVerifier({
        publicKeysByKeyId: JSON.parse(env.LEDGER_PUBLIC_KEYS_JSON) as Record<string, string>,
      })
    : undefined;

const storage = ledgerStorage(env);
const anchorSink = storage ? await createS3AnchorSink(storage) : undefined;
const app = createApp({
  logger,
  telemetry,
  errorReporter,
  ...(provider !== undefined ? { provider } : {}),
  ...(configuredCortexAdapters.length > 0
    ? {
        cortex: {
          ...(env.CORTEX_MODE === 'live'
            ? { adapters: configuredCortexAdapters }
            : { adapter: createDeterministicCortexAdapter({ simulateUsage: false }) }),
          searchLexicon: pool
            ? createCortexPolicySearch(pool, env.CORTEX_MODE === 'live')
            : undefined,
          budget: {
            maxRetries: env.CORTEX_MAX_RETRIES,
            maxModelCalls: env.CORTEX_MAX_MODEL_CALLS,
            maxTokens: env.CORTEX_MAX_TOKENS,
            maxWallClockMs: env.CORTEX_MAX_WALL_CLOCK_MS,
            ...(env.CORTEX_MODE === 'live' && env.CORTEX_MAX_COST_USD !== undefined
              ? { maxCostUsd: env.CORTEX_MAX_COST_USD }
              : {}),
          },
          cooldownMs: env.LLM_FAILOVER_COOLDOWN_MS,
          onFailover: (event) => {
            logger.warn(event, 'cortex_provider_failover');
          },
          tracer,
        },
      }
    : {}),
  bodyLimit: env.REQUEST_BODY_LIMIT,
  trustProxy: env.TRUST_PROXY,
  sharedQuotas: quotas,
  rateLimitWindowMs: env.RATE_LIMIT_WINDOW_MS,
  rateLimitMaxRequests: env.RATE_LIMIT_MAX_REQUESTS,
  rateLimitTenantMaxRequests: env.RATE_LIMIT_TENANT_MAX_REQUESTS,
  rateLimitApiKeyMaxRequests: env.RATE_LIMIT_API_KEY_MAX_REQUESTS,
  maxConcurrentRequests: env.MAX_CONCURRENT_REQUESTS,
  maxInspectionChars: env.MAX_INSPECTION_CHARS,
  inspectionPool,
  ...(env.PRINCIPAL_REF_SECRET !== undefined
    ? { principalRefSecret: Buffer.from(env.PRINCIPAL_REF_SECRET, 'utf8') }
    : {}),
  ...(pool !== undefined
    ? {
        auth: {
          repository: createPostgresApiKeyLookupRepository(pool),
          ...(authCache !== undefined ? { cache: authCache } : {}),
        },
        providerPolicies: createPostgresProviderPolicyRepository(pool),
        consentRepository: createPostgresConsentRepository(pool),
        governance: {
          readRepository: createPostgresGovernancePolicyReadRepository(pool),
          ...(governanceAdminPool !== undefined
            ? { adminRepository: createPostgresGovernanceAdminRepository(governanceAdminPool) }
            : {}),
        },
        repository: createPostgresSentinelRepository(pool),
        approvals: {
          repository: createPostgresApprovalRepository(pool),
          ...(approvalKeys.signer !== undefined ? { signer: approvalKeys.signer } : {}),
          ...(approvalKeys.verifier !== undefined ? { verifier: approvalKeys.verifier } : {}),
        },
        ledger: {
          repository: createPostgresLedgerRepository(pool),
          anchorSink,
          ...(ledgerRootVerifier !== undefined ? { rootVerifier: ledgerRootVerifier } : {}),
        },
        deletions: createPostgresDeletionRepository(pool),
        readinessChecks: {
          database: () => quotas?.ready() ?? false,
          chatProvider: () => configuredProviders.length > 0,
          ...(env.VAJRA_ENV === 'production' ||
          env.VAJRA_ENV === 'staging' ||
          env.NODE_ENV === 'production'
            ? {
                approvalKeys: () =>
                  approvalKeys.signer !== undefined && approvalKeys.verifier !== undefined,
                ledger: () => ledgerRootVerifier !== undefined && anchorSink !== undefined,
                principalRefs: () => env.PRINCIPAL_REF_SECRET !== undefined,
              }
            : {}),
        },
      }
    : {
        readinessChecks: {
          database: () => false,
        },
      }),
});

const server = app.listen(env.PORT, env.HOST, () => {
  logger.info(
    {
      host: env.HOST,
      port: env.PORT,
      nodeEnv: env.NODE_ENV,
      vajraEnv: env.VAJRA_ENV ?? null,
      version: SERVICE_VERSION,
      databaseConfigured: pool !== undefined,
      approvalsSignerConfigured: approvalKeys.signer !== undefined,
      approvalsVerifierConfigured: approvalKeys.verifier !== undefined,
      configuredProviders: configuredProviders.map((p) => p.providerId),
      defaultProvider: env.LLM_DEFAULT_PROVIDER,
      langsmithEnabled: tracer !== undefined,
    },
    'vajra_sentinel_started',
  );
});

function shutdown(signal: string): void {
  logger.info({ signal }, 'vajra_sentinel_shutting_down');
  server.close((err) => {
    const finish = (): void => {
      if (err !== undefined) {
        logger.error({ errorName: err.name }, 'vajra_sentinel_shutdown_error');
        process.exitCode = 1;
        return;
      }
      logger.info({ signal }, 'vajra_sentinel_stopped');
    };

    const cleanupTasks: Promise<unknown>[] = [inspectionPool.close()];
    if (pool !== undefined) {
      cleanupTasks.push(pool.end());
    }
    if (governanceAdminPool !== undefined) {
      cleanupTasks.push(governanceAdminPool.end());
    }
    Promise.all(cleanupTasks).then(finish, (poolErr: unknown) => {
      logger.error(
        { errorName: poolErr instanceof Error ? poolErr.name : 'UnknownError' },
        'vajra_pool_shutdown_error',
      );
      process.exitCode = 1;
    });
  });
}

process.on('SIGINT', () => {
  shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  shutdown('SIGTERM');
});
