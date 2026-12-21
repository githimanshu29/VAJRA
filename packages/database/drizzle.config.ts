import { defineConfig } from 'drizzle-kit';

/**
 * Migration configuration for VAJRA PostgreSQL (Neon / Testcontainers).
 * Migrations run under a dedicated migration_owner role — never the app_runtime role.
 * Schema tables and FORCE RLS policies are introduced in Phase 1.
 */
export default defineConfig({
  schema: './src/schema/index.ts',
  out: './migrations',
  dialect: 'postgresql',
  strict: true,
  dbCredentials: {
    url: process.env['MIGRATION_DATABASE_URL'] ?? '',
  },
});
