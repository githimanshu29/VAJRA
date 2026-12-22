import path from 'node:path';
import { createDbPool } from '../client.js';
import { bootstrapDatabase } from '../migrations.js';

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

loadDotEnvIfPresent();

const migrationUrl = process.env['MIGRATION_DATABASE_URL'];
if (migrationUrl === undefined || migrationUrl.trim().length === 0) {
  console.error('MIGRATION_DATABASE_URL is required (must use migration_owner role).');
  process.exitCode = 1;
} else {
  const adminUrl = process.env['ADMIN_DATABASE_URL'];
  const skipExtensions = process.env['SKIP_EXTENSIONS'] === 'true';

  const migrationPool = createDbPool({ connectionString: migrationUrl, max: 2 });
  const adminPool =
    adminUrl !== undefined && adminUrl.trim().length > 0
      ? createDbPool({ connectionString: adminUrl, max: 2 })
      : undefined;

  try {
    const result = await bootstrapDatabase({
      migrationPool,
      adminPool,
      skipExtensions,
    });
    console.log(JSON.stringify(result, null, 2));
  } finally {
    await migrationPool.end();
    if (adminPool !== undefined) {
      await adminPool.end();
    }
  }
}
