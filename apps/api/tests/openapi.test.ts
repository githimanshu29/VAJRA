import { readFile } from 'node:fs/promises';
import path from 'node:path';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { buildOpenApiDocument, createApp } from '@vajra/api';
import { createLogger } from '@vajra/config';
import {
  apiErrorResponseSchema,
  chatCompletionResponseSchema,
  healthLiveResponseSchema,
  healthReadyResponseSchema,
} from '@vajra/shared-types';
import { buildAllowedChatRequest, createRecordingMockProvider } from '@vajra/testkit';

const OPENAPI_FILE_PATH = path.resolve(import.meta.dirname, '../../../docs/api/openapi.json');

describe('OpenAPI 3.1 contract (@vajra/api)', () => {
  it('stays synchronized with committed docs/api/openapi.json and covers all Phase 1 routes', async () => {
    const generated = buildOpenApiDocument();
    expect(generated['openapi']).toBe('3.1.0');

    const committedRaw = await readFile(OPENAPI_FILE_PATH, 'utf8');
    const committed: unknown = JSON.parse(committedRaw);
    expect(committed).toEqual(generated);

    const paths = generated['paths'] as Record<string, Record<string, Record<string, unknown>>>;
    expect(Object.keys(paths).sort()).toEqual([
      '/health/live',
      '/health/ready',
      '/v1/admin/applications/{applicationId}/purposes',
      '/v1/admin/provider-policies/{applicationId}',
      '/v1/approvals/{requestId}/decide',
      '/v1/approvals/{requestId}/preview',
      '/v1/audit-events',
      '/v1/chat/completions',
      '/v1/decisions/{id}',
      '/v1/deletion-requests',
      '/v1/deletion-requests/{id}',
      '/v1/deletion-requests/{id}/retry',
      '/v1/ledger/events',
      '/v1/ledger/verify',
      '/v1/metrics',
      '/v1/providers',
      '/v1/requests/{id}',
    ]);

    expect(paths['/health/live']?.['get']?.['security']).toBeUndefined();
    expect(paths['/health/ready']?.['get']?.['security']).toBeUndefined();
    expect(paths['/v1/chat/completions']?.['post']?.['security']).toBeDefined();
    expect(paths['/v1/requests/{id}']?.['get']?.['security']).toBeDefined();
    expect(paths['/v1/decisions/{id}']?.['get']?.['security']).toBeDefined();
    expect(paths['/v1/audit-events']?.['get']?.['security']).toBeDefined();
  });

  it('returns live HTTP payloads matching the schemas backing OpenAPI 3.1', async () => {
    const logger = createLogger({ level: 'silent', service: 'openapi-contract-test' });
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      allowUnauthenticatedForTests: true,
    });

    const live = await request(app).get('/health/live');
    expect(live.status).toBe(200);
    expect(healthLiveResponseSchema.safeParse(live.body).success).toBe(true);

    const ready = await request(app).get('/health/ready');
    expect(ready.status).toBe(200);
    expect(healthReadyResponseSchema.safeParse(ready.body).success).toBe(true);

    const completion = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest());
    expect(completion.status).toBe(200);
    expect(chatCompletionResponseSchema.safeParse(completion.body).success).toBe(true);

    const invalid = await request(app).post('/v1/chat/completions').send({ invalid: true });
    expect(invalid.status).toBe(400);
    expect(apiErrorResponseSchema.safeParse(invalid.body).success).toBe(true);
  });
});
