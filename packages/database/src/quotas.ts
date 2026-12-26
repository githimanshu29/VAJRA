import { createHash } from 'node:crypto';
import type pg from 'pg';
import type { LlmProviderId } from '@vajra/shared-types';

export interface GatewayQuotas {
  takeRequest(
    tenantId: string,
    apiKeyId: string,
  ): Promise<{ scope: 'tenant' | 'key'; retryMs: number } | null>;
  takeProvider(id: LlmProviderId): Promise<number>;
  pauseProvider(id: LlmProviderId, ms: number): Promise<void>;
  ready(): Promise<boolean>;
}

export interface QuotaConfig {
  windowMs: number;
  tenantLimit: number;
  keyLimit: number;
  providerRpm: Partial<Record<LlmProviderId, number | undefined>>;
}

const bucket = (kind: 'tenant' | 'key', id: string) =>
  kind + ':' + createHash('sha256').update(id).digest('hex');

export function createPostgresQuotas(pool: pg.Pool, config: QuotaConfig): GatewayQuotas {
  async function provider(id: LlmProviderId, pauseMs: number) {
    const r = await pool.query<{ delay: number }>(
      'SELECT public.vajra_take_slot($1,$2,60000,$3) AS delay',
      ['provider:' + id, config.providerRpm[id] ?? 1000000, pauseMs],
    );
    const delay = r.rows[0]?.delay;
    if (typeof delay !== 'number' || !Number.isSafeInteger(delay) || delay < 0)
      throw new Error('Quota result unavailable');
    return delay;
  }
  return {
    async ready() {
      const r = await pool.query<{
        ready: boolean;
      }>(`SELECT s.ready AND NOT r.rolsuper AND NOT r.rolbypassrls
      AND pg_has_role(current_user,'app_runtime','USAGE')
      AND has_function_privilege(current_user,'public.vajra_take_slot(text,integer,integer,integer)','EXECUTE')
      AND NOT has_table_privilege(current_user,'public.vajra_quota_windows','UPDATE') AS ready
      FROM public.vajra_gateway_schema_ready s JOIN pg_catalog.pg_roles r ON r.rolname=current_user`);
      return r.rows[0]?.ready === true;
    },
    async takeRequest(tenantId, apiKeyId) {
      // Lock in key -> tenant order. A rejected key cannot drain another key's tenant budget.
      const r = await pool.query<{ key_delay: number; tenant_delay: number }>(
        `
      WITH k AS MATERIALIZED (SELECT public.vajra_take_slot($1,$2,$3,0) AS key_delay)
      SELECT key_delay, CASE WHEN key_delay=0 THEN public.vajra_take_slot($4,$5,$3,0) ELSE 0 END AS tenant_delay FROM k`,
        [
          bucket('key', apiKeyId),
          config.keyLimit,
          config.windowMs,
          bucket('tenant', tenantId),
          config.tenantLimit,
        ],
      );
      const row = r.rows[0];
      if (
        !row ||
        ![row.key_delay, row.tenant_delay].every((d) => Number.isSafeInteger(d) && d >= 0)
      )
        throw new Error('Request quota unavailable');
      if (row.key_delay > 0) return { scope: 'key', retryMs: row.key_delay };
      if (row.tenant_delay > 0) return { scope: 'tenant', retryMs: row.tenant_delay };
      return null;
    },
    takeProvider: (id) => provider(id, 0),
    async pauseProvider(id, ms) {
      if (ms > 0) await provider(id, ms);
    },
  };
}
