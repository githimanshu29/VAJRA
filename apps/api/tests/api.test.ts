import crypto from 'node:crypto';
import { Writable } from 'node:stream';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import { createLogger } from '@vajra/config';
import {
  buildAllowedChatRequest,
  buildBlockedByMarkerChatRequest,
  buildBlockedByPolicyTagChatRequest,
  buildReviewRequiredChatRequest,
  createRecordingMockProvider,
} from '@vajra/testkit';
import type { PolicyDecision } from '@vajra/shared-types';
import {
  createInMemoryTokenMappingStore,
  createLocalEnvKms,
  createVaultService,
} from '@vajra/vault';
import type { PolicyEngine } from '@vajra/warden';

function createMemoryLogger() {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      chunks.push(chunk.toString('utf8'));
      callback();
    },
  });
  const logger = createLogger({ level: 'info', service: 'api-test', destination: stream });
  return {
    logger,
    readLogs: () => chunks.join(''),
  };
}

describe('Sentinel API (@vajra/api)', () => {
  it('returns live status from GET /health/live', async () => {
    const { logger } = createMemoryLogger();
    const app = createApp({ logger });
    const res = await request(app).get('/health/live');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('live');
    expect(res.body.service).toBe('vajra-sentinel');
    expect(res.headers['x-request-id']).toBeTruthy();
  });

  it('reports 200 when readiness checks pass and 503 when any check fails', async () => {
    const { logger } = createMemoryLogger();
    const healthyApp = createApp({
      logger,
      readinessChecks: { db: () => true },
    });
    const okRes = await request(healthyApp).get('/health/ready');
    expect(okRes.status).toBe(200);
    expect(okRes.body.status).toBe('ready');

    const degradedApp = createApp({
      logger,
      readinessChecks: {
        db: () => Promise.reject(new Error('db_down')),
      },
    });
    const badRes = await request(degradedApp).get('/health/ready');
    expect(badRes.status).toBe(503);
    expect(badRes.body.status).toBe('not_ready');
    expect(badRes.body.checks.db.status).toBe('error');
  });

  it('ignores caller-supplied x-request-id and logs matched route templates only (no raw URL PII)', async () => {
    const { logger, readLogs } = createMemoryLogger();
    const app = createApp({ logger, allowUnauthenticatedForTests: true });
    const callerId = '9876543210';
    const pathCanary = 'PHONE_CANARY_9876543210';

    const healthRes = await request(app).get('/health/live').set('x-request-id', callerId);
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers['x-request-id']).not.toBe(callerId);
    expect(healthRes.headers['x-request-id']).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );

    const missingRes = await request(app).get(`/unknown/${pathCanary}`);
    expect(missingRes.status).toBe(404);
    const logs = readLogs();
    expect(logs).not.toContain(callerId);
    expect(logs).not.toContain(pathCanary);
    expect(logs).toContain('"route":"/health/live"');
    expect(logs).toContain('"route":"unmatched"');
  });

  it('maps oversized request bodies (entity.too.large) to HTTP 413 without calling provider', async () => {
    const { logger } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      bodyLimit: '1kb',
      allowUnauthenticatedForTests: true,
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest('A'.repeat(2048)));
    expect(res.status).toBe(413);
    expect(res.body.error.code).toBe('payload_too_large');
    expect(res.body.error.type).toBe('invalid_request_error');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('returns 400 without echoing sensitive input on schema failure or malformed JSON', async () => {
    const { logger, readLogs } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const canary = 'PROMPT_CANARY_DO_NOT_ECHO_42';

    const invalidRes = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'synthetic-model-v1',
        messages: [{ role: 'user', content: canary }],
        tenantId: 'injected-tenant',
      });
    expect(invalidRes.status).toBe(400);
    expect(JSON.stringify(invalidRes.body)).not.toContain(canary);
    expect(mockProvider.getCallCount()).toBe(0);

    const malformedRes = await request(app)
      .post('/v1/chat/completions')
      .set('content-type', 'application/json')
      .send(`{"messages":"${canary}"`);
    expect(malformedRes.status).toBe(400);
    expect(malformedRes.body.error.code).toBe('malformed_json');
    expect(JSON.stringify(malformedRes.body)).not.toContain(canary);
    expect(readLogs()).not.toContain(canary);
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('forwards allowed requests to the mock provider without logging raw prompts', async () => {
    const { logger, readLogs } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
    const promptText = 'SYNTHETIC_ALLOWED_CANARY_TEXT_77';

    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest(promptText));

    expect(res.status).toBe(200);
    expect(res.body.object).toBe('chat.completion');
    expect(res.headers['x-vajra-decision-id']).toBeTruthy();
    expect(mockProvider.getCallCount()).toBe(1);
    expect(mockProvider.getCalls()[0]?.payload.messages[0]?.content).toBe(promptText);
    expect(Object.hasOwn(mockProvider.getCalls()[0]?.payload ?? {}, 'metadata')).toBe(false);
    expect(JSON.stringify(mockProvider.getCalls()[0]?.payload)).not.toContain(
      'phase0_eval_allowed',
    );
    expect(readLogs()).not.toContain(promptText);
  });

  it('blocks disallowed requests with 403 and zero outbound provider calls', async () => {
    const { logger, readLogs } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });

    const r1 = await request(app)
      .post('/v1/chat/completions')
      .send(buildBlockedByMarkerChatRequest());
    const r2 = await request(app)
      .post('/v1/chat/completions')
      .send(buildBlockedByPolicyTagChatRequest());

    expect(r1.status).toBe(403);
    expect(r1.body.error.code).toBe('policy_blocked');
    expect(r2.status).toBe(403);
    expect(r2.body.error.code).toBe('policy_blocked');
    expect(mockProvider.getCallCount()).toBe(0);
    expect(readLogs()).not.toContain('[VAJRA_TEST_BLOCK]');
  });

  it('returns 202 and zero outbound calls when human approval is required', async () => {
    const { logger } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildReviewRequiredChatRequest());

    expect(res.status).toBe(202);
    expect(res.body.status).toBe('pending_approval');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('fails closed with 503 and zero outbound calls if policy returns invalid output', async () => {
    const { logger } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const corruptEngine: PolicyEngine = {
      policyVersion: 'corrupt-v0',
      evaluate() {
        return {
          decisionId: crypto.randomUUID(),
          decision: 'ALLOW_BYPASS',
          baseDecision: 'ALLOW_UNMODIFIED',
          route: 'deterministic_fast_path',
          policyVersion: 'corrupt-v0',
          ruleIds: [],
          reasonCode: 'corrupt',
          evaluatedAt: new Date().toISOString(),
        } as unknown as PolicyDecision;
      },
    };
    const app = createApp({
      logger,
      provider: mockProvider,
      policyEngine: corruptEngine,
      allowUnauthenticatedForTests: true,
    });

    const res = await request(app).post('/v1/chat/completions').send(buildAllowedChatRequest());
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('invalid_policy_decision');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('tokenizes actionable PII with Vault and stores encrypted mapping without leaking raw PII', async () => {
    const { logger, readLogs } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const synthPan = 'ABCPZ1234K';
    const vault = createVaultService({
      kms: createLocalEnvKms({
        activeKeyId: 'test-key-v1',
        keys: { 'test-key-v1': crypto.randomBytes(32) },
      }),
      mappingStore: createInMemoryTokenMappingStore(),
    });
    const app = createApp({
      logger,
      provider: mockProvider,
      redactionMode: 'tokenize',
      vault,
      allowUnauthenticatedForTests: true,
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest(`Verify synthetic PAN ${synthPan}.`));

    expect(res.status).toBe(200);
    expect(res.headers['x-vajra-input-redacted']).toBe('true');
    expect(mockProvider.getCallCount()).toBe(1);
    const sentContent = mockProvider.getCalls()[0]?.payload.messages[0]?.content ?? '';
    expect(sentContent).toMatch(/<<VAJRA_TOK_IN_PAN_[a-f0-9]{16}>>/);
    expect(sentContent).not.toContain(synthPan);
    expect(readLogs()).not.toContain(synthPan);

    const requestId = res.headers['x-request-id'];
    expect(typeof requestId).toBe('string');
    if (typeof requestId !== 'string') {
      throw new Error('Expected x-request-id response header to be a string.');
    }
    const restored = await vault.reidentify({
      text: sentContent,
      tenantId: '00000000-0000-4000-8000-000000000000',
      requestId,
      authorization: {
        authorized: true,
        tenantId: '00000000-0000-4000-8000-000000000000',
        requestId,
        purpose: 'api-test-verify',
      },
    });
    expect(restored.restoredCount).toBe(1);
    expect(restored.text).toBe(`Verify synthetic PAN ${synthPan}.`);
  });

  it('fails closed with 503 when redactionMode is tokenize without a configured Vault', async () => {
    const { logger } = createMemoryLogger();
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      redactionMode: 'tokenize',
      allowUnauthenticatedForTests: true,
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send(buildAllowedChatRequest('Verify synthetic PAN ABCPZ1234K.'));

    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('redaction_unavailable');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('enforces Output DLP parity for probable, possible, and obfuscated provider outputs', async () => {
    const synthPan = 'ABCPZ1234K';
    const synthBank = '12345678901234';
    const badUid = '234567890120'; // Fails Verhoeff (valid check for 23456789012 is computed != 0)

    // 1. Probable findings (bank account + context-cued typo Aadhaar) are masked.
    {
      const { logger, readLogs } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider({
        responseText: `Check khata no: ${synthBank} and My Aadhaar is ${badUid}.`,
      });
      const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest('Clean prompt.'));

      expect(res.status).toBe(200);
      expect(res.headers['x-vajra-output-redacted']).toBe('true');
      const content = res.body.choices[0]?.message?.content ?? '';
      expect(content).toContain('[REDACTED_IN_BANK_ACCOUNT]');
      expect(content).toContain('[REDACTED_IN_AADHAAR]');
      expect(content).not.toContain(synthBank);
      expect(content).not.toContain(badUid);
      expect(readLogs()).not.toContain(synthBank);
      expect(readLogs()).not.toContain(badUid);
    }

    // 2. Possible bare ambiguous candidate (no context cue) is allowed unmodified in output.
    {
      const { logger } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider({
        responseText: 'Invoice 202612219999 confirmed.',
      });
      const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest('Clean prompt.'));

      expect(res.status).toBe(200);
      expect(res.headers['x-vajra-output-redacted']).toBeUndefined();
      expect(res.body.choices[0]?.message?.content).toBe('Invoice 202612219999 confirmed.');
    }

    // 3. Zero-width obfuscated PAN echoed by provider is blocked (503) without echoing PII.
    {
      const obfPan = Array.from(synthPan).join('\u200B');
      const { logger, readLogs } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider({
        responseText: `Echo ${obfPan}`,
      });
      const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest('Clean prompt.'));

      expect(res.status).toBe(503);
      expect(res.body.error.code).toBe('output_policy_violation');
      expect(res.body.error.ruleIds).toContain('VAJRA-P2-OUT-BLOCK-OBFUSCATED-001');
      expect(JSON.stringify(res.body)).not.toContain(obfPan);
      expect(JSON.stringify(res.body)).not.toContain(synthPan);
      expect(readLogs()).not.toContain(obfPan);
      expect(readLogs()).not.toContain(synthPan);
    }
  });

  it('enforces mandatory egress re-scan on both ALLOW_REDACTED and ALLOW_UNMODIFIED paths', async () => {
    const synthPan = 'ABCPZ1234K';
    const synthPhone = '+91 9876543210';
    const obfPan = Array.from(synthPan).join('\u200B');

    // 1. ALLOW_REDACTED with buggy transformer that fails to redact PAN -> 503, 0 provider calls.
    {
      const { logger, readLogs } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const app = createApp({
        logger,
        provider: mockProvider,
        redactionTransformer: (input) => ({
          messages: [...input.messages],
          redactedCount: 0,
          entityTypes: [],
        }),
        allowUnauthenticatedForTests: true,
      });

      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest(`Please verify PAN ${synthPan}.`));

      expect(res.status).toBe(503);
      expect(res.body.error.code).toBe('egress_verification_failed');
      expect(res.headers['x-vajra-input-redacted']).toBeUndefined();
      expect(mockProvider.getCallCount()).toBe(0);
      expect(JSON.stringify(res.body)).not.toContain(synthPan);
      expect(readLogs()).not.toContain(synthPan);
    }

    // 2. ALLOW_REDACTED with buggy transformer that introduces obfuscated PII -> 503, 0 calls.
    {
      const { logger, readLogs } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const app = createApp({
        logger,
        provider: mockProvider,
        redactionTransformer: () => ({
          messages: [{ role: 'user', content: `Rewritten ${obfPan}` }],
          redactedCount: 1,
          entityTypes: ['IN_PAN'],
        }),
        allowUnauthenticatedForTests: true,
      });

      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest(`Please verify PAN ${synthPan}.`));

      expect(res.status).toBe(503);
      expect(res.body.error.code).toBe('egress_verification_failed');
      expect(mockProvider.getCallCount()).toBe(0);
      expect(readLogs()).not.toContain(obfPan);
      expect(readLogs()).not.toContain(synthPan);
    }

    // 3. ALLOW_UNMODIFIED from a buggy/bypassing policyEngine on a request with PII -> 503, 0 calls.
    {
      const { logger, readLogs } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const bypassingEngine: PolicyEngine = {
        policyVersion: 'bypass-bug-v0',
        evaluate() {
          return {
            decisionId: crypto.randomUUID(),
            decision: 'ALLOW_UNMODIFIED',
            baseDecision: 'ALLOW_UNMODIFIED',
            route: 'deterministic_fast_path',
            policyVersion: 'bypass-bug-v0',
            ruleIds: [],
            reasonCode: 'buggy_allow',
            evaluatedAt: new Date().toISOString(),
          };
        },
      };
      const app = createApp({
        logger,
        provider: mockProvider,
        policyEngine: bypassingEngine,
        allowUnauthenticatedForTests: true,
      });

      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest(`Call ${synthPhone} for PAN ${synthPan}.`));

      expect(res.status).toBe(503);
      expect(res.body.error.code).toBe('egress_verification_failed');
      expect(mockProvider.getCallCount()).toBe(0);
      expect(JSON.stringify(res.body)).not.toContain(synthPan);
      expect(JSON.stringify(res.body)).not.toContain('9876543210');
      expect(readLogs()).not.toContain(synthPan);
      expect(readLogs()).not.toContain('9876543210');
    }

    // 4. Control: ALLOW_UNMODIFIED with bare ambiguous `possible` candidate still passes egress.
    {
      const { logger } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send(buildAllowedChatRequest('Invoice 202612219999 confirmed.'));

      expect(res.status).toBe(200);
      expect(mockProvider.getCallCount()).toBe(1);
    }
  });

  it('redacts cross-message same-role PAN across both messages and skips role boundaries', async () => {
    // 1. Adjacent user messages splitting ABCPE1234F -> both fragments redacted, surrounding text intact.
    {
      const { logger, readLogs } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send({
          model: 'synthetic-model-v1',
          messages: [
            { role: 'user', content: 'My PAN is ABCPE' },
            { role: 'user', content: '1234F please verify.' },
          ],
        });

      expect(res.status).toBe(200);
      expect(res.headers['x-vajra-input-redacted']).toBe('true');
      const sentMessages = mockProvider.getCalls()[0]?.payload.messages ?? [];
      expect(sentMessages[0]?.content).toBe('My PAN is [REDACTED_IN_PAN]');
      expect(sentMessages[1]?.content).toBe('[REDACTED_IN_PAN] please verify.');
      expect(readLogs()).not.toContain('ABCPE');
      expect(readLogs()).not.toContain('1234F');
    }

    // 2. Buggy transformer leaving cross-message fragments unredacted -> egress re-scan blocks (503).
    {
      const { logger } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const app = createApp({
        logger,
        provider: mockProvider,
        redactionTransformer: (input) => ({
          messages: [...input.messages],
          redactedCount: 0,
          entityTypes: [],
        }),
        allowUnauthenticatedForTests: true,
      });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send({
          model: 'synthetic-model-v1',
          messages: [
            { role: 'user', content: 'My PAN is ABCPE' },
            { role: 'user', content: '1234F please verify.' },
          ],
        });

      expect(res.status).toBe(503);
      expect(res.body.error.code).toBe('egress_verification_failed');
      expect(mockProvider.getCallCount()).toBe(0);
    }

    // 3. Bounded cross-role split (user + assistant) is now redacted per message in v0.5.0
    // so provider-bound conversations cannot reconstruct identifiers across role boundaries.
    {
      const { logger } = createMemoryLogger();
      const mockProvider = createRecordingMockProvider();
      const app = createApp({ logger, provider: mockProvider, allowUnauthenticatedForTests: true });
      const res = await request(app)
        .post('/v1/chat/completions')
        .send({
          model: 'synthetic-model-v1',
          messages: [
            { role: 'user', content: 'My PAN is ABCPE' },
            { role: 'assistant', content: '1234F is a suffix example.' },
          ],
        });

      expect(res.status).toBe(200);
      expect(res.headers['x-vajra-input-redacted']).toBe('true');
      const sentMessages = mockProvider.getCalls()[0]?.payload.messages ?? [];
      expect(sentMessages[0]?.content).toBe('My PAN is [REDACTED_IN_PAN]');
      expect(sentMessages[1]?.content).toBe('[REDACTED_IN_PAN] is a suffix example.');
    }
  });
});
