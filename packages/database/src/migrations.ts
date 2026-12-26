import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type pg from 'pg';

export interface DatabaseMigrationStep {
  readonly name: string;
  readonly role: 'admin' | 'migration_owner';
  readonly optional: boolean;
}

export const DATABASE_MIGRATIONS: readonly DatabaseMigrationStep[] = [
  { name: '000_extensions.sql', role: 'admin', optional: true },
  { name: '001_roles.sql', role: 'admin', optional: false },
  { name: '002_phase1_schema_and_rls.sql', role: 'migration_owner', optional: false },
  { name: '003_auth_lookup_security.sql', role: 'admin', optional: false },
  { name: '004_phase1_hardening.sql', role: 'migration_owner', optional: false },
  { name: '005_auth_lookup_v2_security.sql', role: 'admin', optional: false },
  { name: '006_tighten_app_runtime_grants.sql', role: 'migration_owner', optional: false },
  { name: '007_phase3_lexicon_schema_and_rls.sql', role: 'migration_owner', optional: false },
  { name: '008_phase3_2_governance_principal_ref.sql', role: 'migration_owner', optional: false },
  { name: '009_phase3_2_registered_purposes.sql', role: 'migration_owner', optional: false },
  { name: '010_auth_lookup_v3_security.sql', role: 'admin', optional: false },
  { name: '011_phase4_cortex_threads.sql', role: 'migration_owner', optional: false },
  { name: '012_phase4_checkpoint_schema.sql', role: 'admin', optional: false },
  { name: '013_phase4_approval_grants.sql', role: 'migration_owner', optional: false },
  { name: '014_provider_policies.sql', role: 'migration_owner', optional: false },
  { name: '015_phase6_ledger_and_anchors.sql', role: 'migration_owner', optional: false },
  { name: '016_phase7_deletion_and_outbox.sql', role: 'migration_owner', optional: false },
  { name: '017_worker_ledger_append.sql', role: 'migration_owner', optional: false },
  { name: '018_consent_evidence_and_retention.sql', role: 'migration_owner', optional: false },
  { name: '019_tighten_checkpoint_runtime.sql', role: 'admin', optional: false },
  { name: '020_governance_admin_role.sql', role: 'admin', optional: false },
  { name: '021_governance_admin_grants_and_rls.sql', role: 'migration_owner', optional: false },
  { name: '022_gateway_quotas.sql', role: 'migration_owner', optional: false },
] as const;

export const PHASE1_SQL_FILES = DATABASE_MIGRATIONS.map((step) => step.name);
export type Phase1SqlFile = (typeof DATABASE_MIGRATIONS)[number]['name'];

export class MigrationChecksumMismatchError extends Error {
  public readonly migrationName: string;

  constructor(migrationName: string) {
    super(`Migration checksum mismatch for already-applied file: ${migrationName}`);
    this.name = 'MigrationChecksumMismatchError';
    this.migrationName = migrationName;
  }
}

export class MissingAdminConnectionError extends Error {
  public readonly migrationName: string;

  constructor(migrationName: string) {
    super(`ADMIN_DATABASE_URL is required to apply pending admin migration: ${migrationName}`);
    this.name = 'MissingAdminConnectionError';
    this.migrationName = migrationName;
  }
}

/**
 * Loads a reviewed SQL migration file from packages/database/sql/.
 * Relative URL resolves identically from both src/ (Vitest/tsx) and dist/ (compiled Node).
 */
export async function readPhase1SqlFile(fileName: string): Promise<string> {
  const fileUrl = new URL(`../sql/${fileName}`, import.meta.url);
  return readFile(fileUrl, 'utf8');
}

function sha256Hex(content: string): string {
  // Normalize CRLF -> LF so Windows git checkouts match canonical LF migration checksums.
  return crypto.createHash('sha256').update(content.replace(/\r\n/g, '\n'), 'utf8').digest('hex');
}

export interface BootstrapDatabaseOptions {
  readonly adminPool?: pg.Pool | undefined;
  readonly migrationPool: pg.Pool;
  readonly skipExtensions?: boolean | undefined;
  readonly sqlOverrides?: Readonly<Record<string, string>> | undefined;
}

export interface BootstrapDatabaseResult {
  readonly applied: readonly string[];
  readonly skipped: readonly string[];
}

async function ensureMigrationsTable(migrationPool: pg.Pool): Promise<void> {
  await migrationPool.query(`
    CREATE TABLE IF NOT EXISTS public.vajra_schema_migrations (
      name text PRIMARY KEY,
      checksum text NOT NULL,
      executed_by text NOT NULL,
      applied_at timestamptz NOT NULL DEFAULT now()
    );
    REVOKE ALL ON TABLE public.vajra_schema_migrations FROM PUBLIC;
  `);
}

async function loadAppliedMigrations(
  migrationPool: pg.Pool,
): Promise<Map<string, { checksum: string }>> {
  const tableCheck = await migrationPool.query<{ exists: boolean }>(
    `SELECT EXISTS (
       SELECT 1
       FROM pg_catalog.pg_tables
       WHERE schemaname = 'public' AND tablename = 'vajra_schema_migrations'
     ) AS exists;`,
  );
  if (tableCheck.rows[0]?.exists !== true) {
    return new Map();
  }
  const rows = await migrationPool.query<{ name: string; checksum: string }>(
    'SELECT name, checksum FROM public.vajra_schema_migrations;',
  );
  return new Map(rows.rows.map((row) => [row.name, { checksum: row.checksum }]));
}

/**
 * Repeatable, checksum-verified, role-separated SQL bootstrap & migration runner.
 * - Executes extension/role/SECURITY DEFINER ownership scripts via `adminPool`.
 * - Executes schema, FORCE RLS, and grant scripts via `migrationPool` (`migration_owner`).
 * - Skips already-applied steps after verifying SHA-256 checksums match.
 * - Never executes migrations as `app_runtime`.
 */
export async function bootstrapDatabase(
  options: BootstrapDatabaseOptions,
): Promise<BootstrapDatabaseResult> {
  const applied: string[] = [];
  const skipped: string[] = [];
  const existing = await loadAppliedMigrations(options.migrationPool);
  let trackingTableReady = existing.size > 0;

  for (const step of DATABASE_MIGRATIONS) {
    if (options.skipExtensions === true && step.name === '000_extensions.sql') {
      skipped.push(step.name);
      continue;
    }

    const sqlText = options.sqlOverrides?.[step.name] ?? (await readPhase1SqlFile(step.name));
    const checksum = sha256Hex(sqlText);
    const recorded = existing.get(step.name);

    if (recorded !== undefined) {
      if (recorded.checksum !== checksum) {
        throw new MigrationChecksumMismatchError(step.name);
      }
      skipped.push(step.name);
      continue;
    }

    if (step.role === 'admin') {
      if (options.adminPool === undefined) {
        if (step.optional) {
          skipped.push(step.name);
          continue;
        }
        throw new MissingAdminConnectionError(step.name);
      }
      await options.adminPool.query(sqlText);
    } else {
      await options.migrationPool.query(sqlText);
    }

    // Create tracking table once migration_owner has schema CREATE permission (after 001_roles.sql).
    if (!trackingTableReady && step.name === '001_roles.sql') {
      await ensureMigrationsTable(options.migrationPool);
      trackingTableReady = true;
    }

    if (trackingTableReady) {
      await options.migrationPool.query(
        'INSERT INTO public.vajra_schema_migrations (name, checksum, executed_by) VALUES ($1, $2, $3);',
        [step.name, checksum, step.role],
      );
    } else {
      // Track 000_extensions.sql immediately after 001_roles.sql creates the table.
      existing.set(step.name, { checksum });
    }

    applied.push(step.name);
  }

  // Ensure optional 000_extensions.sql applied before 001_roles.sql is also recorded.
  if (trackingTableReady) {
    for (const [name, meta] of existing.entries()) {
      await options.migrationPool.query(
        `INSERT INTO public.vajra_schema_migrations (name, checksum, executed_by)
         VALUES ($1, $2, 'admin')
         ON CONFLICT (name) DO NOTHING;`,
        [name, meta.checksum],
      );
    }
  }

  return { applied, skipped };
}
