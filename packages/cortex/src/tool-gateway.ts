import {
  createPostgresLexiconRetriever,
  createLocalHashEmbeddingProvider,
  type CreatePostgresLexiconRetrieverOptions,
} from '@vajra/lexicon';
import {
  consentLookupToolInputSchema,
  consentLookupToolOutputSchema,
  cortexToolNameSchema,
  lexiconSearchToolInputSchema,
  lexiconSearchToolOutputSchema,
  policyCatalogToolInputSchema,
  policyCatalogToolOutputSchema,
  type CortexAgentId,
  type CortexConsentSummary,
  type CortexToolAuditEntry,
  type CortexToolName,
  type RetrievedPassage,
} from '@vajra/shared-types';

/**
 * Explicit per-agent read-only capability matrix.
 * No shell, JavaScript eval, raw SQL, or unrestricted HTTP tools exist.
 */
export const AGENT_TOOL_CAPABILITIES: Readonly<Record<CortexAgentId, readonly CortexToolName[]>> = {
  classifier: [],
  policy_analyst: ['lexicon_search', 'policy_catalog'],
  risk_assessor: ['consent_lookup'],
  remediation: ['policy_catalog'],
};

export interface LexiconSearchHandlerInput {
  readonly tenantId: string;
  readonly jurisdiction: string;
  readonly classifications: readonly ('public' | 'internal')[];
  readonly query: string;
  readonly topK: number;
  readonly mode: 'sparse_fts' | 'dense_vector' | 'hybrid_rrf';
}

export interface ConsentLookupHandlerInput {
  readonly tenantId: string;
  readonly dataPrincipalRef: string | null;
  readonly purpose: string;
}

export interface CortexToolHandlers {
  readonly searchLexicon: (
    input: LexiconSearchHandlerInput,
  ) => Promise<readonly RetrievedPassage[]>;
  readonly lookupConsent: (input: ConsentLookupHandlerInput) => Promise<CortexConsentSummary>;
}

/** Serve effective tenant policy from the local full-text index. No embedding API or reranker. */
export function createCortexPolicySearch(
  pool: CreatePostgresLexiconRetrieverOptions['pool'],
  publicOnly: boolean,
): CortexToolHandlers['searchLexicon'] {
  const embeddingProvider = createLocalHashEmbeddingProvider();
  const retriever = createPostgresLexiconRetriever({
    pool,
    embeddingProvider,
    providerPolicy: null,
  });
  const { embeddingModel, embeddingVersion } = embeddingProvider.metadata;
  return async ({ tenantId, query, topK, jurisdiction, classifications }) => {
    // Keep only policy keywords and identifier types from the agent's metadata query.
    const terms = [
      ...new Set(
        query.toLowerCase().match(/\b(?:in_[a-z_]+|obfuscated|redaction|approval|privacy)\b/g) ??
          [],
      ),
    ].map((term) => term.replace(/^in_/, '').replaceAll('_', ' '));
    const result = await retriever.retrieve({
      tenantId,
      query: terms.length ? terms.join(' OR ') : 'personal data',
      jurisdiction,
      topK,
      mode: 'sparse_fts',
      classifications: publicOnly ? classifications.filter((v) => v === 'public') : classifications,
      embeddingModel,
      embeddingVersion,
    });
    return result.passages;
  };
}

export interface CreateCortexToolGatewayOptions {
  readonly tenantId: string;
  readonly jurisdiction: string;
  readonly dataPrincipalRef: string | null;
  readonly registeredPurpose: string | null;
  readonly policyVersion: string;
  readonly activeRuleIds: readonly string[];
  readonly maxToolCalls: number;
  readonly handlers: CortexToolHandlers;
}

export type ToolGatewayResult =
  | { readonly ok: true; readonly data: unknown }
  | {
      readonly ok: false;
      readonly reason: 'denied_capability' | 'denied_budget' | 'invalid_input' | 'error';
    };

export interface CortexToolGateway {
  invoke(agentId: CortexAgentId, toolName: string, rawInput: unknown): Promise<ToolGatewayResult>;
  getCallCount(): number;
  getAudit(): readonly CortexToolAuditEntry[];
  getRetrievedPassages(): readonly RetrievedPassage[];
}

function nowMs(): number {
  return Number(process.hrtime.bigint()) / 1_000_000;
}

/**
 * Schema-validated, capability-checked Tool Gateway.
 * Tenant ID, jurisdiction, safe policy classifications, and dataPrincipalRef are
 * strictly injected by the gateway — agents can never override them.
 */
export function createCortexToolGateway(
  options: CreateCortexToolGatewayOptions,
): CortexToolGateway {
  const audit: CortexToolAuditEntry[] = [];
  const retrievedPassages: RetrievedPassage[] = [];
  let callsUsed = 0;

  const recordAudit = (
    agentId: CortexAgentId,
    toolName: CortexToolName,
    outcome: CortexToolAuditEntry['outcome'],
    startedMs: number,
  ): void => {
    audit.push({
      agentId,
      toolName,
      outcome,
      latencyMs: Math.round((nowMs() - startedMs) * 100) / 100,
    });
  };

  return {
    async invoke(
      agentId: CortexAgentId,
      toolName: string,
      rawInput: unknown,
    ): Promise<ToolGatewayResult> {
      const startedMs = nowMs();
      const parsedTool = cortexToolNameSchema.safeParse(toolName);
      if (!parsedTool.success) {
        return { ok: false, reason: 'denied_capability' };
      }
      const tool = parsedTool.data;

      if (!AGENT_TOOL_CAPABILITIES[agentId].includes(tool)) {
        recordAudit(agentId, tool, 'denied_capability', startedMs);
        return { ok: false, reason: 'denied_capability' };
      }

      if (callsUsed >= options.maxToolCalls) {
        recordAudit(agentId, tool, 'denied_budget', startedMs);
        return { ok: false, reason: 'denied_budget' };
      }

      if (tool === 'lexicon_search') {
        const parsedInput = lexiconSearchToolInputSchema.safeParse(rawInput);
        if (!parsedInput.success) {
          recordAudit(agentId, tool, 'invalid_input', startedMs);
          return { ok: false, reason: 'invalid_input' };
        }
        callsUsed += 1;
        try {
          const passages = await options.handlers.searchLexicon({
            tenantId: options.tenantId,
            jurisdiction: options.jurisdiction,
            classifications: ['public', 'internal'],
            query: parsedInput.data.query,
            topK: parsedInput.data.topK,
            mode: parsedInput.data.mode,
          });
          const parsedOutput = lexiconSearchToolOutputSchema.safeParse({
            passages: [...passages],
          });
          if (!parsedOutput.success) {
            recordAudit(agentId, tool, 'error', startedMs);
            return { ok: false, reason: 'error' };
          }
          retrievedPassages.push(...parsedOutput.data.passages);
          recordAudit(agentId, tool, 'ok', startedMs);
          return { ok: true, data: parsedOutput.data };
        } catch {
          recordAudit(agentId, tool, 'error', startedMs);
          return { ok: false, reason: 'error' };
        }
      }

      if (tool === 'consent_lookup') {
        const parsedInput = consentLookupToolInputSchema.safeParse(rawInput);
        if (!parsedInput.success) {
          recordAudit(agentId, tool, 'invalid_input', startedMs);
          return { ok: false, reason: 'invalid_input' };
        }
        callsUsed += 1;
        try {
          const consent = await options.handlers.lookupConsent({
            tenantId: options.tenantId,
            dataPrincipalRef: options.dataPrincipalRef,
            purpose: options.registeredPurpose ?? parsedInput.data.purpose,
          });
          const parsedOutput = consentLookupToolOutputSchema.safeParse(consent);
          if (!parsedOutput.success) {
            recordAudit(agentId, tool, 'error', startedMs);
            return { ok: false, reason: 'error' };
          }
          recordAudit(agentId, tool, 'ok', startedMs);
          return { ok: true, data: parsedOutput.data };
        } catch {
          recordAudit(agentId, tool, 'error', startedMs);
          return { ok: false, reason: 'error' };
        }
      }

      // policy_catalog
      const parsedInput = policyCatalogToolInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        recordAudit(agentId, tool, 'invalid_input', startedMs);
        return { ok: false, reason: 'invalid_input' };
      }
      callsUsed += 1;
      const catalog = policyCatalogToolOutputSchema.safeParse({
        policyVersion: options.policyVersion,
        activeRuleIds: [...options.activeRuleIds],
      });
      if (!catalog.success) {
        recordAudit(agentId, tool, 'error', startedMs);
        return { ok: false, reason: 'error' };
      }
      recordAudit(agentId, tool, 'ok', startedMs);
      return { ok: true, data: catalog.data };
    },

    getCallCount(): number {
      return callsUsed;
    },

    getAudit(): readonly CortexToolAuditEntry[] {
      return [...audit];
    },

    getRetrievedPassages(): readonly RetrievedPassage[] {
      return [...retrievedPassages];
    },
  };
}
