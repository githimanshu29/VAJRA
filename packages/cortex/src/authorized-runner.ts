import { PostgresSaver } from '@langchain/langgraph-checkpoint-postgres';
import type pg from 'pg';
import type { CortexThreadRepository } from '@vajra/database';
import type { CortexSanitizedState } from '@vajra/shared-types';
import {
  invokeCortexGraph,
  resumeCortexGraphInterrupt,
  type CortexGraphHandle,
  type CortexGraphRunOutput,
  type HumanReviewResume,
} from './graph.js';

export const DEFAULT_CORTEX_THREAD_TTL_MS = 24 * 60 * 60 * 1000;

export class CortexThreadAccessError extends Error {
  constructor() {
    super('Cortex thread is not accessible for the authenticated tenant.');
    this.name = 'CortexThreadAccessError';
  }
}

/**
 * Controlled deployment/bootstrap setup for LangGraph's internal checkpoint tables.
 * `PostgresSaver.setup()` unconditionally executes `CREATE SCHEMA IF NOT EXISTS`, which
 * requires database-level CREATE permission even when the schema already exists. Run
 * setup via an admin connection once during deployment, then keep `checkpoint_runtime`
 * strictly scoped to row-level DML on the 4 checkpoint tables (no CREATE, DROP, or TRUNCATE).
 */
export async function setupCortexCheckpointTables(
  adminPool: pg.Pool,
  schema = 'langgraph_checkpoint',
): Promise<void> {
  if (!/^[a-z_][a-z0-9_]*$/.test(schema)) {
    throw new Error('Invalid checkpoint schema name.');
  }
  const setupSaver = new PostgresSaver(adminPool, undefined, { schema });
  await setupSaver.setup();
  await adminPool.query(
    `REVOKE ALL ON ALL TABLES IN SCHEMA "${schema}" FROM PUBLIC, app_runtime, worker_runtime, auth_lookup;
     GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "${schema}" TO checkpoint_runtime;`,
  );
}

/**
 * Registers the opaque thread UUID under FORCE RLS (`cortex_threads`) BEFORE invoking
 * the LangGraph workflow, then updates its lifecycle status (`interrupted | completed | failed`).
 */
export async function invokeAuthorizedCortexGraph(input: {
  readonly graph: CortexGraphHandle;
  readonly threadRepository: CortexThreadRepository;
  readonly state: CortexSanitizedState;
  readonly ttlMs?: number | undefined;
}): Promise<CortexGraphRunOutput> {
  const expiresAt = new Date(Date.now() + (input.ttlMs ?? DEFAULT_CORTEX_THREAD_TTL_MS));
  await input.threadRepository.registerThread({
    tenantId: input.state.tenantId,
    requestId: input.state.requestId,
    threadId: input.state.threadId,
    expiresAt,
  });

  try {
    const run = await invokeCortexGraph({ graph: input.graph, state: input.state });
    await input.threadRepository.updateThreadStatus(
      input.state.tenantId,
      input.state.threadId,
      run.interrupted ? 'interrupted' : run.result.failedClosed ? 'failed' : 'completed',
    );
    return run;
  } catch (err) {
    await input.threadRepository
      .updateThreadStatus(input.state.tenantId, input.state.threadId, 'failed')
      .catch(() => undefined);
    throw err;
  }
}

/**
 * Strictly verifies tenant ownership, `interrupted` state, and non-expiration in
 * `public.cortex_threads` (FORCE RLS) BEFORE touching `langgraph_checkpoint`.
 */
export async function resumeAuthorizedCortexGraph(input: {
  readonly graph: CortexGraphHandle;
  readonly threadRepository: CortexThreadRepository;
  readonly tenantId: string;
  readonly threadId: string;
  readonly resume: HumanReviewResume;
}): Promise<CortexGraphRunOutput> {
  const owned = await input.threadRepository.getOwnedThread(input.tenantId, input.threadId);
  if (owned === null || owned.status !== 'interrupted' || owned.expiresAt.getTime() <= Date.now()) {
    throw new CortexThreadAccessError();
  }

  const run = await resumeCortexGraphInterrupt({
    graph: input.graph,
    threadId: input.threadId,
    resume: input.resume,
  });
  await input.threadRepository.updateThreadStatus(
    input.tenantId,
    input.threadId,
    run.interrupted ? 'interrupted' : run.result.failedClosed ? 'failed' : 'completed',
  );
  return run;
}

/**
 * Retention cleanup: lists expired non-purged thread IDs for a tenant, deletes their
 * checkpoint rows from `langgraph_checkpoint` via `checkpoint_runtime`, and marks
 * their registry entries `'expired'`.
 */
export async function pruneExpiredCortexThreads(input: {
  readonly tenantId: string;
  readonly threadRepository: CortexThreadRepository;
  readonly checkpointer: PostgresSaver;
  readonly now?: Date | undefined;
}): Promise<{ readonly prunedCount: number; readonly prunedThreadIds: readonly string[] }> {
  const expiredIds = await input.threadRepository.listExpiredThreadIds(input.tenantId, input.now);
  if (expiredIds.length === 0) {
    return { prunedCount: 0, prunedThreadIds: [] };
  }

  await input.checkpointer.prune([...expiredIds], { strategy: 'delete' });
  for (const threadId of expiredIds) {
    await input.threadRepository.updateThreadStatus(input.tenantId, threadId, 'expired');
  }
  return { prunedCount: expiredIds.length, prunedThreadIds: expiredIds };
}
