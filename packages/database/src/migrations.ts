import { readFile } from 'node:fs/promises';

export const PHASE1_SQL_FILES = [
  '000_extensions.sql',
  '001_roles.sql',
  '002_phase1_schema_and_rls.sql',
  '003_auth_lookup_security.sql',
] as const;

export type Phase1SqlFile = (typeof PHASE1_SQL_FILES)[number];

/**
 * Loads a reviewed Phase 1 SQL file from packages/database/sql/.
 * Relative URL resolves identically from both src/ (Vitest/tsx) and dist/ (compiled Node).
 */
export async function readPhase1SqlFile(fileName: Phase1SqlFile): Promise<string> {
  const fileUrl = new URL(`../sql/${fileName}`, import.meta.url);
  return readFile(fileUrl, 'utf8');
}
