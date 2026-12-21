import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createLogger } from '@vajra/config';
import { InspectionPoolError, type PiiInspectionPool } from '@vajra/pii-engine';
import { createRecordingMockProvider } from '@vajra/testkit';
import { createApp } from '../src/app.js';

describe('Sentinel inspection size cap & worker-pool fail-closed handling (Task 2)', () => {
  it('returns HTTP 413 without calling provider when messages exceed maxInspectionChars', async () => {
    const mock = createRecordingMockProvider();
    const app = createApp({
      logger: createLogger({ level: 'silent' }),
      provider: mock,
      allowUnauthenticatedForTests: true,
      maxInspectionChars: 500,
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'gpt-test',
        messages: [{ role: 'user', content: 'x'.repeat(600) }],
      });

    expect(res.status).toBe(413);
    expect(mock.getCallCount()).toBe(0);
  });

  it('fails closed with HTTP 503 and zero provider egress when worker pool rejects overload or fails', async () => {
    const mock = createRecordingMockProvider();
    const fakePool = {
      inspectMessages: () => Promise.reject(new InspectionPoolError('queue_full')),
      inspectText: () => Promise.reject(new InspectionPoolError('queue_full')),
    } as unknown as PiiInspectionPool;

    const app = createApp({
      logger: createLogger({ level: 'silent' }),
      provider: mock,
      allowUnauthenticatedForTests: true,
      inspectionPool: fakePool,
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'gpt-test',
        messages: [{ role: 'user', content: 'Hello clean request' }],
      });

    expect(res.status).toBe(503);
    const body = res.body as { error?: { code?: string } };
    expect(body.error?.code).toBe('inspection_unavailable');
    expect(mock.getCallCount()).toBe(0);
  });
});
