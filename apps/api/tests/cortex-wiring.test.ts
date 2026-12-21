import crypto from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '@vajra/api';
import { createLogger } from '@vajra/config';
import {
  createBufferedCortexTracer,
  createDeterministicCortexAdapter,
  type CortexModelAdapter,
} from '@vajra/cortex';
import { createRecordingMockProvider } from '@vajra/testkit';

describe('Sentinel -> Cortex agentic_analysis wiring (Slice 4D)', () => {
  const logger = createLogger({ level: 'silent', service: 'cortex-wiring-test' });

  it('tightens deterministically routed agentic_analysis without leaking raw PII to Cortex traces', async () => {
    const obfPan = Array.from('ABCPZ1234K').join('\u200B');
    const tracer = createBufferedCortexTracer();
    const mockProvider = createRecordingMockProvider();

    // Adapter sees no active consent -> tightens REQUIRE_HUMAN_APPROVAL to BLOCK.
    const app = createApp({
      logger,
      provider: mockProvider,
      cortex: {
        adapter: createDeterministicCortexAdapter(),
        tracer,
        toolHandlers: {
          searchLexicon: () => Promise.resolve([]),
          lookupConsent: () =>
            Promise.resolve({
              hasActiveConsent: false,
              purpose: 'kyc_support',
              source: 'structured_db',
            }),
        },
      },
      allowUnauthenticatedForTests: true,
    });

    const res = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: `Check ${obfPan} please.` }],
        metadata: { purpose: 'kyc_support', dataPrincipalRef: 'dp_raw_test_user' },
      });

    // Wait — dataPrincipalRef triggers 503 if principalRefSecret missing; use secret below!
    expect(res.status).toBe(503);
    expect(mockProvider.getCallCount()).toBe(0);

    const appWithSecret = createApp({
      logger,
      provider: mockProvider,
      principalRefSecret: crypto.randomBytes(32),
      cortex: {
        adapter: createDeterministicCortexAdapter(),
        tracer,
        toolHandlers: {
          searchLexicon: () => Promise.resolve([]),
          lookupConsent: () =>
            Promise.resolve({
              hasActiveConsent: false,
              purpose: 'kyc_support',
              source: 'structured_db',
            }),
        },
      },
      allowUnauthenticatedForTests: true,
    });

    const tightened = await request(appWithSecret)
      .post('/v1/chat/completions')
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: `Check ${obfPan} please.` }],
        metadata: { purpose: 'kyc_support', dataPrincipalRef: 'dp_raw_test_user' },
      });

    expect(tightened.status).toBe(403);
    expect(tightened.body.error.ruleIds).toContain('VAJRA-P4-CORTEX-TIGHTENED-001');
    expect(mockProvider.getCallCount()).toBe(0);

    const events = tracer.getEvents();
    expect(events).toHaveLength(1);
    expect(JSON.stringify(events)).not.toContain('ABCPZ1234K');
    expect(JSON.stringify(events)).not.toContain(obfPan);
    expect(JSON.stringify(events)).not.toContain('dp_raw_test_user');
  });

  it('fails closed on Cortex adapter exceptions without calling the provider', async () => {
    const mockProvider = createRecordingMockProvider();
    const throwingAdapter: CortexModelAdapter = {
      adapterId: 'throwing-adapter',
      adapterVersion: '1.0.0',
      runClassifier: () => Promise.reject(new Error('boom')),
      runPolicyAnalyst: () => Promise.reject(new Error('boom')),
      runRiskAssessor: () => Promise.reject(new Error('boom')),
      runRemediation: () => Promise.reject(new Error('boom')),
    };
    const app = createApp({
      logger,
      provider: mockProvider,
      cortex: { adapter: throwingAdapter },
      allowUnauthenticatedForTests: true,
    });

    const obfPan = Array.from('ABCPZ1234K').join('\u200B');
    const res = await request(app)
      .post('/v1/chat/completions')
      .send({
        model: 'synthetic-eval-model-v1',
        messages: [{ role: 'user', content: `Check ${obfPan}` }],
      });

    expect(res.status).toBe(202);
    expect(res.body.ruleIds).toContain('VAJRA-P4-CORTEX-FAILCLOSED-001');
    expect(mockProvider.getCallCount()).toBe(0);
  });
});
