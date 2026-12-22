import { existsSync } from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import type { ChatMessage, PiiInspectionResult } from '@vajra/shared-types';
import {
  DEFAULT_MAX_INSPECTION_CHARS,
  InspectionSizeLimitError,
  type MessageInspectionResult,
} from './inspect.js';

export type InspectionPoolErrorCode =
  'queue_full' | 'timeout' | 'worker_crashed' | 'aborted' | 'pool_closed';

export class InspectionPoolError extends Error {
  public readonly code: InspectionPoolErrorCode;

  constructor(code: InspectionPoolErrorCode, message?: string) {
    super(message ?? `PII inspection pool failed closed (${code}).`);
    this.name = 'InspectionPoolError';
    this.code = code;
  }
}

export interface PiiInspectionPoolOptions {
  readonly size?: number | undefined;
  readonly maxQueueSize?: number | undefined;
  readonly taskTimeoutMs?: number | undefined;
  readonly startupTimeoutMs?: number | undefined;
  readonly maxInspectionChars?: number | undefined;
}

export interface PiiInspectionPoolStats {
  readonly activeWorkers: number;
  readonly busyWorkers: number;
  readonly queuedTasks: number;
  readonly maxQueueSize: number;
  readonly completedTasks: number;
  readonly failedTasks: number;
  readonly rejectedQueueFull: number;
  readonly timedOutTasks: number;
  readonly restartedWorkers: number;
}

export interface PoolCallOptions {
  readonly signal?: AbortSignal | undefined;
}

type TaskPayload =
  | { readonly kind: 'text'; readonly text: string; readonly maxInspectionChars: number }
  | {
      readonly kind: 'messages';
      readonly messages: readonly ChatMessage[];
      readonly maxInspectionChars: number;
    };

interface QueuedTask {
  readonly id: number;
  readonly payload: TaskPayload;
  readonly signal?: AbortSignal | undefined;
  readonly onAbort?: (() => void) | undefined;
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: Error) => void;
}

interface WorkerSlot {
  worker: Worker;
  ready: boolean;
  awaitingReady: boolean;
  busy: boolean;
  currentTask: QueuedTask | null;
  timer: NodeJS.Timeout | null;
  abortCleanup: (() => void) | null;
}

type WorkerResponseMessage =
  | { readonly kind: 'ready' }
  | {
      readonly id: number;
      readonly ok: boolean;
      readonly result?: unknown;
      readonly code?: 'size_limit' | 'worker_error';
      readonly observedChars?: number;
      readonly maxChars?: number;
    };

function resolveWorkerUrl(): URL {
  const siblingJs = new URL('./inspection-worker.js', import.meta.url);
  if (existsSync(fileURLToPath(siblingJs))) {
    return siblingJs;
  }
  const distJs = new URL('../dist/inspection-worker.js', import.meta.url);
  if (existsSync(fileURLToPath(distJs))) {
    return distJs;
  }
  throw new Error(
    'Compiled inspection-worker.js not found. Run `npm run build` before creating PiiInspectionPool.',
  );
}

/**
 * Bounded `worker_threads` pool protecting the Node.js event loop from CPU-heavy PII scans.
 * - Fixed worker count + bounded FIFO queue (immediate `queue_full` backpressure).
 * - Per-task execution timeout terminates and respawns stuck workers.
 * - Worker crashes fail only the in-flight task fail-closed and respawn the slot.
 * - AbortSignal cancels queued or in-flight work without leaking raw PII.
 */
export class PiiInspectionPool {
  private readonly workerUrl: URL;
  private readonly size: number;
  private readonly maxQueueSize: number;
  private readonly taskTimeoutMs: number;
  private readonly startupTimeoutMs: number;
  private readonly maxInspectionChars: number;

  private readonly slots: WorkerSlot[] = [];
  private readonly queue: QueuedTask[] = [];
  private nextTaskId = 1;
  private closed = false;

  private completedTasks = 0;
  private failedTasks = 0;
  private rejectedQueueFull = 0;
  private timedOutTasks = 0;
  private restartedWorkers = 0;

  constructor(options: PiiInspectionPoolOptions = {}) {
    const defaultSize = Math.min(4, Math.max(1, os.availableParallelism() - 1));
    this.size = Math.max(1, Math.min(16, Math.trunc(options.size ?? defaultSize)));
    this.maxQueueSize = Math.max(1, Math.trunc(options.maxQueueSize ?? 32));
    this.taskTimeoutMs = Math.max(10, Math.trunc(options.taskTimeoutMs ?? 1_000));
    this.startupTimeoutMs = Math.max(
      this.taskTimeoutMs,
      Math.trunc(options.startupTimeoutMs ?? 10_000),
    );
    this.maxInspectionChars = Math.max(
      1,
      Math.trunc(options.maxInspectionChars ?? DEFAULT_MAX_INSPECTION_CHARS),
    );
    this.workerUrl = resolveWorkerUrl();

    for (let i = 0; i < this.size; i += 1) {
      this.slots.push(this.createSlot());
    }
  }

  private attachWorkerListeners(slot: WorkerSlot, worker: Worker): void {
    worker.on('message', (msg: WorkerResponseMessage) => {
      if (slot.worker === worker) {
        this.handleWorkerMessage(slot, msg);
      }
    });
    worker.on('error', () => {
      if (slot.worker === worker) {
        this.handleWorkerFailure(slot, 'worker_crashed');
      }
    });
    worker.on('exit', (code) => {
      if (!this.closed && slot.worker === worker && code !== 0) {
        this.handleWorkerFailure(slot, 'worker_crashed');
      }
    });
  }

  private createSlot(): WorkerSlot {
    const worker = new Worker(this.workerUrl, { execArgv: [] });
    const slot: WorkerSlot = {
      worker,
      ready: false,
      awaitingReady: false,
      busy: false,
      currentTask: null,
      timer: null,
      abortCleanup: null,
    };
    this.attachWorkerListeners(slot, worker);
    return slot;
  }

  private clearSlotHandles(slot: WorkerSlot): void {
    if (slot.timer !== null) {
      clearTimeout(slot.timer);
      slot.timer = null;
    }
    if (slot.abortCleanup !== null) {
      slot.abortCleanup();
      slot.abortCleanup = null;
    }
  }

  private handleWorkerMessage(slot: WorkerSlot, msg: WorkerResponseMessage): void {
    if ('kind' in msg) {
      slot.ready = true;
      const pending = slot.currentTask;
      if (pending !== null && slot.awaitingReady) {
        slot.awaitingReady = false;
        if (slot.timer !== null) {
          clearTimeout(slot.timer);
        }
        slot.timer = setTimeout(() => {
          if (slot.currentTask === pending) {
            this.handleWorkerFailure(slot, 'timeout');
          }
        }, this.taskTimeoutMs);
        slot.worker.postMessage({ id: pending.id, ...pending.payload });
      }
      return;
    }

    const task = slot.currentTask;
    if (task === null || task.id !== msg.id) {
      return;
    }
    this.clearSlotHandles(slot);
    slot.awaitingReady = false;
    slot.currentTask = null;
    slot.busy = false;

    if (msg.ok) {
      this.completedTasks += 1;
      task.resolve(msg.result);
    } else {
      this.failedTasks += 1;
      if (msg.code === 'size_limit') {
        task.reject(
          new InspectionSizeLimitError(
            msg.observedChars ?? this.maxInspectionChars + 1,
            msg.maxChars ?? this.maxInspectionChars,
          ),
        );
      } else {
        task.reject(new InspectionPoolError('worker_crashed', 'Inspection worker returned error.'));
      }
    }

    this.dispatchNext();
  }

  private handleWorkerFailure(slot: WorkerSlot, code: InspectionPoolErrorCode): void {
    const task = slot.currentTask;
    const oldWorker = slot.worker;
    this.clearSlotHandles(slot);
    slot.ready = false;
    slot.awaitingReady = false;
    slot.currentTask = null;
    slot.busy = false;

    if (task !== null) {
      this.failedTasks += 1;
      if (code === 'timeout') {
        this.timedOutTasks += 1;
      }
      task.reject(new InspectionPoolError(code));
    }

    void oldWorker.terminate().catch(() => undefined);

    if (!this.closed) {
      const freshWorker = new Worker(this.workerUrl, { execArgv: [] });
      slot.worker = freshWorker;
      this.attachWorkerListeners(slot, freshWorker);
      this.restartedWorkers += 1;
      this.dispatchNext();
    }
  }

  private attachAndRun(slot: WorkerSlot, task: QueuedTask): void {
    if (task.signal?.aborted === true) {
      this.failedTasks += 1;
      task.reject(new InspectionPoolError('aborted'));
      this.dispatchNext();
      return;
    }

    slot.busy = true;
    slot.currentTask = task;
    const timeoutMs = slot.ready ? this.taskTimeoutMs : this.startupTimeoutMs;
    slot.awaitingReady = !slot.ready;

    slot.timer = setTimeout(() => {
      if (slot.currentTask === task) {
        this.handleWorkerFailure(slot, 'timeout');
      }
    }, timeoutMs);

    if (task.signal !== undefined) {
      const onAbort = (): void => {
        if (slot.currentTask === task) {
          this.handleWorkerFailure(slot, 'aborted');
        }
      };
      task.signal.addEventListener('abort', onAbort, { once: true });
      slot.abortCleanup = () => {
        task.signal?.removeEventListener('abort', onAbort);
      };
    }

    if (slot.ready) {
      slot.worker.postMessage({ id: task.id, ...task.payload });
    }
  }

  private dispatchNext(): void {
    if (this.closed) {
      return;
    }
    while (this.queue.length > 0) {
      const idleSlot = this.slots.find((s) => !s.busy);
      if (idleSlot === undefined) {
        return;
      }
      const next = this.queue.shift();
      if (next === undefined) {
        return;
      }
      if (next.signal !== undefined && next.onAbort !== undefined) {
        next.signal.removeEventListener('abort', next.onAbort);
      }
      this.attachAndRun(idleSlot, next);
    }
  }

  private enqueue<T>(payload: TaskPayload, options?: PoolCallOptions): Promise<T> {
    if (this.closed) {
      return Promise.reject(new InspectionPoolError('pool_closed'));
    }
    if (options?.signal?.aborted === true) {
      return Promise.reject(new InspectionPoolError('aborted'));
    }

    const idleSlot = this.slots.find((s) => !s.busy);
    if (idleSlot === undefined && this.queue.length >= this.maxQueueSize) {
      this.rejectedQueueFull += 1;
      return Promise.reject(
        new InspectionPoolError('queue_full', 'PII inspection queue is saturated.'),
      );
    }

    const id = this.nextTaskId;
    this.nextTaskId += 1;

    return new Promise<T>((resolve, reject) => {
      const onAbort =
        options?.signal !== undefined
          ? (): void => {
              const idx = this.queue.findIndex((entry) => entry.id === id);
              if (idx >= 0) {
                this.queue.splice(idx, 1);
                this.failedTasks += 1;
                reject(new InspectionPoolError('aborted'));
              }
            }
          : undefined;

      const task: QueuedTask = {
        id,
        payload,
        signal: options?.signal,
        onAbort,
        resolve: (value: unknown) => {
          resolve(value as T);
        },
        reject,
      };

      if (idleSlot !== undefined) {
        this.attachAndRun(idleSlot, task);
      } else {
        if (options?.signal !== undefined && onAbort !== undefined) {
          options.signal.addEventListener('abort', onAbort, { once: true });
        }
        this.queue.push(task);
      }
    });
  }

  public inspectText(text: string, options?: PoolCallOptions): Promise<PiiInspectionResult> {
    if (text.length > this.maxInspectionChars) {
      return Promise.reject(new InspectionSizeLimitError(text.length, this.maxInspectionChars));
    }
    return this.enqueue<PiiInspectionResult>(
      { kind: 'text', text, maxInspectionChars: this.maxInspectionChars },
      options,
    );
  }

  public inspectMessages(
    messages: readonly ChatMessage[],
    options?: PoolCallOptions,
  ): Promise<MessageInspectionResult[]> {
    let totalChars = 0;
    for (const msg of messages) {
      totalChars += msg.content.length;
    }
    if (totalChars > this.maxInspectionChars) {
      return Promise.reject(new InspectionSizeLimitError(totalChars, this.maxInspectionChars));
    }
    return this.enqueue<MessageInspectionResult[]>(
      { kind: 'messages', messages, maxInspectionChars: this.maxInspectionChars },
      options,
    );
  }

  public getStats(): PiiInspectionPoolStats {
    return {
      activeWorkers: this.closed ? 0 : this.slots.length,
      busyWorkers: this.slots.filter((s) => s.busy).length,
      queuedTasks: this.queue.length,
      maxQueueSize: this.maxQueueSize,
      completedTasks: this.completedTasks,
      failedTasks: this.failedTasks,
      rejectedQueueFull: this.rejectedQueueFull,
      timedOutTasks: this.timedOutTasks,
      restartedWorkers: this.restartedWorkers,
    };
  }

  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;

    while (this.queue.length > 0) {
      const task = this.queue.shift();
      if (task !== undefined) {
        if (task.signal !== undefined && task.onAbort !== undefined) {
          task.signal.removeEventListener('abort', task.onAbort);
        }
        task.reject(new InspectionPoolError('pool_closed'));
      }
    }

    await Promise.all(
      this.slots.map(async (slot) => {
        this.clearSlotHandles(slot);
        if (slot.currentTask !== null) {
          const pending = slot.currentTask;
          slot.currentTask = null;
          pending.reject(new InspectionPoolError('pool_closed'));
        }
        await slot.worker.terminate();
      }),
    );
  }
}
