import * as fc from 'fast-check';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import { createLogger } from '@vajra/config';
import { computeVerhoeffCheckDigit } from '@vajra/pii-engine';
import type { DecisionLevel, LlmProvider } from '@vajra/shared-types';
import { createRecordingMockProvider } from '@vajra/testkit';
import { decisionRank, maxRestriction } from '@vajra/warden';

function makeStaticReplyProvider(reply: string): LlmProvider {
  return {
    providerId: 'recording-mock-static',
    complete: () =>
      Promise.resolve({
        id: 'cmpl-static',
        object: 'chat.completion',
        created: 1_766_000_000,
        model: 'recording-mock-model',
        choices: [
          { index: 0, message: { role: 'assistant', content: reply }, finish_reason: 'stop' },
        ],
        usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
      }),
  };
}

describe('Stage D: Output DLP, post-transform egress re-scan, and Warden monotonicity', () => {
  const logger = createLogger({ level: 'silent', service: 'dlp-egress-test' });

  it('redacts multiple PII types & odd groupings in provider output and blocks Aadhaar / obfuscated output', async () => {
    const validUid = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;

    // 1. Multiple PII types in provider reply -> all masked cleanly.
    const multiReply =
      'PAN AB CPE 1234 F, phone 98 765 432 10, email ops@example.test, reversed PAN F 4321 EPCBA.';
    const appMulti = createApp({
      logger,
      provider: makeStaticReplyProvider(multiReply),
      allowUnauthenticatedForTests: true,
      nodeEnv: 'test',
      vajraEnv: 'test',
    });
    const resMulti = await request(appMulti)
      .post('/v1/chat/completions')
      .send({ model: 't', messages: [{ role: 'user', content: 'Summarize status.' }] });
    expect(resMulti.status).toBe(200);
    const content = String(resMulti.body.choices[0].message.content);
    expect(content).not.toContain('AB CPE 1234 F');
    expect(content).not.toContain('98 765 432 10');
    expect(content).not.toContain('ops@example.test');
    expect(content).not.toContain('F 4321 EPCBA');
    expect(resMulti.headers['x-vajra-output-redacted']).toBe('true');

    // 2. Obfuscated PAN inside provider output -> blocked 503 output_policy_violation.
    const obfReply = 'Echo \u0410B\u200B CPE 1234 F verbatim.';
    const appObf = createApp({
      logger,
      provider: makeStaticReplyProvider(obfReply),
      allowUnauthenticatedForTests: true,
      nodeEnv: 'test',
      vajraEnv: 'test',
    });
    const resObf = await request(appObf)
      .post('/v1/chat/completions')
      .send({ model: 't', messages: [{ role: 'user', content: 'Summarize status.' }] });
    expect(resObf.status).toBe(503);
    expect(resObf.body.error.code).toBe('output_policy_violation');

    // 3. Valid Aadhaar in provider output -> blocked 503 output_policy_violation.
    const appUid = createApp({
      logger,
      provider: makeStaticReplyProvider(`Leaked ${validUid} here.`),
      allowUnauthenticatedForTests: true,
      nodeEnv: 'test',
      vajraEnv: 'test',
    });
    const resUid = await request(appUid)
      .post('/v1/chat/completions')
      .send({ model: 't', messages: [{ role: 'user', content: 'Summarize status.' }] });
    expect(resUid.status).toBe(503);
    expect(resUid.body.error.code).toBe('output_policy_violation');
  });

  it('fails closed (503 egress_verification_failed, 0 vendor calls) if a redaction transformer introduces new sensitive PII', async () => {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      redactionTransformer: () =>
        Promise.resolve({
          messages: [{ role: 'user', content: 'Defective redactor leaked ABCPZ1234K' }],
          redactedCount: 1,
          entityTypes: ['IN_PAN'],
        }),
      allowUnauthenticatedForTests: true,
      nodeEnv: 'test',
      vajraEnv: 'test',
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send({ model: 't', messages: [{ role: 'user', content: 'My PAN is ABC-PE-1234-F.' }] });
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('egress_verification_failed');
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('rejects tools/tool_calls payloads in strict OpenAI proxy subset before reaching provider', async () => {
    const mockProvider = createRecordingMockProvider();
    const app = createApp({
      logger,
      provider: mockProvider,
      allowUnauthenticatedForTests: true,
      nodeEnv: 'test',
      vajraEnv: 'test',
    });
    const res = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 't',
        messages: [{ role: 'user', content: 'Run shell tool' }],
        tools: [{ type: 'function', function: { name: 'exec_shell' } }],
      });
    expect(res.status).toBe(400);
    expect(mockProvider.getCallCount()).toBe(0);
  });

  it('preserves Warden monotonic restriction lattice under arbitrary agent recommendations', async () => {
    const levels = fc.constantFrom<DecisionLevel>(
      'ALLOW_UNMODIFIED',
      'ALLOW_REDACTED',
      'REQUIRE_HUMAN_APPROVAL',
      'BLOCK',
    );
    await fc.assert(
      fc.property(levels, fc.array(levels, { maxLength: 8 }), (base, agentRecs) => {
        const result = maxRestriction(base, agentRecs);
        expect(decisionRank(result)).toBeGreaterThanOrEqual(decisionRank(base));
        for (const rec of agentRecs) {
          expect(decisionRank(result)).toBeGreaterThanOrEqual(decisionRank(rec));
        }
      }),
    );
  });
});
