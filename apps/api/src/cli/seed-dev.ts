import path from 'node:path';
import { generateApiKey, hashApiKeySecret } from '@vajra/auth';
import { createDbPool } from '@vajra/database';
import { providerSlugSchema } from '@vajra/shared-types';

const DEV_TENANT_SLUG = 'local-dev';
const DEV_TENANT_NAME = 'VAJRA Local Dev Tenant';
const DEV_APP_SLUG = 'vajra-web-console';
const DEV_APP_NAME = 'VAJRA Web Console';
const DEV_ALLOWED_PURPOSES = [
  'kyc_support',
  'customer_support',
  'policy_qa',
  'general_chat',
] as const;
const DEV_SCOPES = [
  'chat:complete',
  'approvals:read',
  'approvals:decide',
  'audit:read',
  'requests:read',
  'decisions:read',
  'deletions:read',
  'deletions:write',
] as const;

function loadDotEnvIfPresent(): void {
  const candidates = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(import.meta.dirname, '../../../../.env'),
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

function assertLocalDevOnly(): void {
  const nodeEnv = process.env['NODE_ENV'] ?? 'development';
  const vajraEnv = process.env['VAJRA_ENV'] ?? 'development';
  if (nodeEnv === 'production' || vajraEnv === 'production' || vajraEnv === 'staging') {
    throw new Error(
      `db:seed:dev refused when NODE_ENV="${nodeEnv}" and VAJRA_ENV="${vajraEnv}". Use explicit provisioning in staging/production.`,
    );
  }
}

function parseAllowedProviders(raw: string | undefined): string[] {
  const source = raw !== undefined && raw.trim().length > 0 ? raw : 'groq,gemini';
  const slugs = source
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);
  if (slugs.length === 0) {
    throw new Error('SEED_ALLOWED_PROVIDERS must contain at least one provider slug.');
  }
  return slugs.map((slug) => providerSlugSchema.parse(slug));
}

async function main(): Promise<void> {
  loadDotEnvIfPresent();
  assertLocalDevOnly();

  const adminUrl = process.env['ADMIN_DATABASE_URL'];
  if (adminUrl === undefined || adminUrl.trim().length === 0) {
    throw new Error(
      'ADMIN_DATABASE_URL is required (app_runtime cannot write tenants, applications, provider_policies, or api_keys).',
    );
  }

  const allowedProviders = parseAllowedProviders(process.env['SEED_ALLOWED_PROVIDERS']);
  const pool = createDbPool({ connectionString: adminUrl, max: 2 });

  try {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const tenantRes = await client.query<{ id: string }>(
        `INSERT INTO public.tenants (slug, display_name, status)
         VALUES ($1, $2, 'active')
         ON CONFLICT (slug) DO UPDATE SET display_name = EXCLUDED.display_name, updated_at = now()
         RETURNING id;`,
        [DEV_TENANT_SLUG, DEV_TENANT_NAME],
      );
      const tenantId = tenantRes.rows[0]?.id;
      if (tenantId === undefined) {
        throw new Error('Failed to upsert local-dev tenant.');
      }

      const appRes = await client.query<{ id: string }>(
        `INSERT INTO public.applications (tenant_id, name, slug, environment, status, allowed_purposes)
         VALUES ($1, $2, $3, 'development', 'active', $4::text[])
         ON CONFLICT (tenant_id, slug) DO UPDATE
           SET name = EXCLUDED.name,
               allowed_purposes = EXCLUDED.allowed_purposes,
               status = 'active',
               updated_at = now()
         RETURNING id;`,
        [tenantId, DEV_APP_NAME, DEV_APP_SLUG, [...DEV_ALLOWED_PURPOSES]],
      );
      const applicationId = appRes.rows[0]?.id;
      if (applicationId === undefined) {
        throw new Error('Failed to upsert vajra-web-console application.');
      }

      await client.query(
        `INSERT INTO public.provider_policies
           (tenant_id, application_id, allowed_providers, allowed_fallback_providers, policy_version, enabled)
         VALUES ($1, $2, $3::text[], $3::text[], 'dev-local-v1', true)
         ON CONFLICT (tenant_id, application_id) DO UPDATE
           SET allowed_providers = EXCLUDED.allowed_providers,
               allowed_fallback_providers = EXCLUDED.allowed_fallback_providers,
               policy_version = EXCLUDED.policy_version,
               enabled = true,
               updated_at = now();`,
        [tenantId, applicationId, allowedProviders],
      );

      const generated = generateApiKey();
      const keyHash = await hashApiKeySecret(generated.keySecret);
      const keyRes = await client.query<{ id: string }>(
        `INSERT INTO public.api_keys
           (tenant_id, application_id, key_prefix, key_hash, label, scopes, status)
         VALUES ($1, $2, $3, $4, 'local-web-console-dev', $5::text[], 'active')
         RETURNING id;`,
        [tenantId, applicationId, generated.keyPrefix, keyHash, [...DEV_SCOPES]],
      );
      const apiKeyId = keyRes.rows[0]?.id;
      if (apiKeyId === undefined) {
        throw new Error('Failed to create local dev API key.');
      }

      await client.query('COMMIT');

      console.log(
        JSON.stringify(
          {
            status: 'seeded',
            tenantId,
            tenantSlug: DEV_TENANT_SLUG,
            applicationId,
            applicationSlug: DEV_APP_SLUG,
            apiKeyId,
            keyPrefix: generated.keyPrefix,
            scopes: DEV_SCOPES,
            allowedPurposes: DEV_ALLOWED_PURPOSES,
            allowedProviders,
            policyVersion: 'dev-local-v1',
          },
          null,
          2,
        ),
      );
      console.log('');
      console.log(
        'Copy this one-time key into apps/web/.env.local (it is NOT stored in plaintext):',
      );
      console.log(`VAJRA_API_KEY=${generated.plaintextKey}`);
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : 'Seed failed.');
  process.exitCode = 1;
});
