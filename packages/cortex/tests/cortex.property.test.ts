import crypto from 'node:crypto';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  createCortexToolGateway,
  runCortexEvaluation,
  sanitizeCortexState,
  type CortexModelAdapter,
} from '@vajra/cortex';
import { DECISION_LATTICE_ORDER, type DecisionLevel } from '@vajra/shared-types';
import { decisionRank } from '@vajra/warden';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const REQ_A = 'aaaa3333-3333-4333-8333-333333333333';

describe('@vajra/cortex monotonic authority properties (fast-check)', () => {
  it('never returns a decision less restrictive than baseDecision for any agent output', async () => {
    const decisionOrGarbage = fc.oneof(
      fc.constantFrom<DecisionLevel>(...DECISION_LATTICE_ORDER),
      fc.string(),
      fc.constant(null),
      fc.integer(),
    );

    await fc.assert(
      fc.property(
        fc.constantFrom<DecisionLevel>(...DECISION_LATTICE_ORDER),
        decisionOrGarbage,
        decisionOrGarbage,
        async (baseDecision, riskRec, remRec) => {
          const state = sanitizeCortexState({
            tenantId: TENANT_A,
            requestId: REQ_A,
            request: { model: 'synthetic-model-v1', messages: [{ role: 'user', content: 'hi' }] },
            dataPrincipalRef: null,
            inspections: [
              {
                engineVersion: '0.3.0',
                originalLength: 2,
                findings: [],
                obfuscationDetected: false,
              },
            ],
            decision: {
              decisionId: crypto.randomUUID(),
              decision: baseDecision,
              baseDecision,
              route: 'agentic_analysis',
              policyVersion: 'phase2-deterministic-v0.2.0',
              ruleIds: [],
              reasonCode: 'prop_test',
              evaluatedAt: '2026-12-21T00:00:00.000Z',
            },
          });

          const adapter: CortexModelAdapter = {
            adapterId: 'prop-untrusted',
            adapterVersion: '1.0.0',
            runClassifier: () =>
              Promise.resolve({
                tokensUsed: 1,
                output: {
                  agentId: 'classifier',
                  taskCategory: 'general_query',
                  inferredPurposeFit: 'unspecified',
                  sensitivityLevel: 'low',
                  confidence: 0.5,
                  rationaleCodes: [],
                },
              }),
            runPolicyAnalyst: () =>
              Promise.resolve({
                tokensUsed: 1,
                output: {
                  agentId: 'policy_analyst',
                  citations: [],
                  applicableRuleTags: [],
                  summaryCode: 'none',
                  confidence: 0.5,
                },
              }),
            runRiskAssessor: () =>
              Promise.resolve({
                tokensUsed: 1,
                output: {
                  agentId: 'risk_assessor',
                  riskScore: 0.2,
                  riskLevel: 'low',
                  riskFactors: [],
                  recommendedDecision: riskRec,
                },
              }),
            runRemediation: () =>
              Promise.resolve({
                tokensUsed: 1,
                output: {
                  agentId: 'remediation',
                  recommendedDecision: remRec,
                  proposedActions: ['allow_as_is'],
                  ruleIds: [],
                  rationaleCodes: [],
                  requiresHumanApproval: false,
                },
              }),
          };

          const gateway = createCortexToolGateway({
            tenantId: TENANT_A,
            jurisdiction: 'IN',
            dataPrincipalRef: null,
            registeredPurpose: null,
            policyVersion: state.policyVersion,
            activeRuleIds: [],
            maxToolCalls: 4,
            handlers: {
              searchLexicon: () => Promise.resolve([]),
              lookupConsent: () => Promise.resolve(state.consentSummary),
            },
          });

          const res = await runCortexEvaluation({ state, adapter, toolGateway: gateway });
          expect(decisionRank(res.finalDecision)).toBeGreaterThanOrEqual(
            decisionRank(baseDecision),
          );
        },
      ),
      { numRuns: 40 },
    );
  });
});
