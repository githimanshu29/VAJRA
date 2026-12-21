import type { LexiconRetriever } from '@vajra/lexicon';
import { verifyCitations } from '@vajra/lexicon';
import type { RetrievalMode, RetrievedPassage } from '@vajra/shared-types';
import {
  LEXICON_AS_OF,
  LEXICON_CORPUS_V1_QUERIES,
  LEXICON_CORPUS_V1_VERSION,
  LEXICON_TENANT_A,
  type LexiconEvalQuery,
} from '../datasets/lexicon-corpus-v1.js';

export interface RetrievalArmConfig {
  readonly armId: string;
  readonly mode: RetrievalMode;
  readonly rerank: 'none' | 'lexical_overlap';
  readonly expandParent: boolean;
}

export const LEXICON_ABLATION_ARMS: readonly RetrievalArmConfig[] = [
  { armId: 'sparse_fts', mode: 'sparse_fts', rerank: 'none', expandParent: false },
  { armId: 'dense_vector', mode: 'dense_vector', rerank: 'none', expandParent: false },
  { armId: 'hybrid_rrf', mode: 'hybrid_rrf', rerank: 'none', expandParent: false },
  {
    armId: 'hybrid_rrf_rerank_lexical',
    mode: 'hybrid_rrf',
    rerank: 'lexical_overlap',
    expandParent: false,
  },
  {
    armId: 'hybrid_rrf_parent_expanded',
    mode: 'hybrid_rrf',
    rerank: 'none',
    expandParent: true,
  },
];

export interface RetrievalArmMetrics {
  readonly armId: string;
  readonly mode: RetrievalMode;
  readonly rerank: 'none' | 'lexical_overlap';
  readonly expandParent: boolean;
  readonly evaluatedQueryCount: number;
  readonly trapQueryCount: number;
  readonly recallAt3: number;
  readonly recallAt5: number;
  readonly mrr: number;
  readonly ndcgAt5: number;
  readonly validCitationRate: number;
  readonly forgedCitationAcceptedCount: number;
  readonly staleVersionRetrievalCount: number;
  readonly unauthorizedRetrievalCount: number;
  readonly crossTenantLeakCount: number;
  readonly latencyP50Ms: number;
  readonly latencyP95Ms: number;
  readonly missesAt5: readonly string[];
}

export interface LexiconAblationReport {
  readonly datasetVersion: string;
  readonly embeddingModel: string;
  readonly embeddingVersion: string;
  readonly executedAt: string;
  readonly arms: readonly RetrievalArmMetrics[];
  readonly methodologyNote: string;
}

export function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

export function computePercentile(sortedValues: readonly number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((percentile / 100) * sortedValues.length) - 1),
  );
  return sortedValues[idx] ?? 0;
}

/**
 * Computes deduplicated document-slug Recall@K, reciprocal rank, and binary-relevance nDCG@K.
 */
export function scoreRankedSlugs(
  rankedSlugs: readonly string[],
  expectedSlugs: readonly string[],
): { recallAt3: number; recallAt5: number; rr: number; ndcgAt5: number } {
  if (expectedSlugs.length === 0) {
    return { recallAt3: 0, recallAt5: 0, rr: 0, ndcgAt5: 0 };
  }
  const expectedSet = new Set(expectedSlugs);
  const uniqueTop5: string[] = [];
  for (const slug of rankedSlugs) {
    if (!uniqueTop5.includes(slug)) {
      uniqueTop5.push(slug);
    }
    if (uniqueTop5.length >= 5) break;
  }

  const hitsAt3 = uniqueTop5.slice(0, 3).filter((s) => expectedSet.has(s)).length;
  const hitsAt5 = uniqueTop5.filter((s) => expectedSet.has(s)).length;

  let rr = 0;
  let dcg = 0;
  for (let i = 0; i < uniqueTop5.length; i += 1) {
    const slug = uniqueTop5[i];
    if (slug !== undefined && expectedSet.has(slug)) {
      if (rr === 0) {
        rr = 1 / (i + 1);
      }
      dcg += 1 / Math.log2(i + 2);
    }
  }

  const idealCount = Math.min(expectedSet.size, 5);
  let idcg = 0;
  for (let i = 0; i < idealCount; i += 1) {
    idcg += 1 / Math.log2(i + 2);
  }

  return {
    recallAt3: hitsAt3 / expectedSet.size,
    recallAt5: hitsAt5 / expectedSet.size,
    rr,
    ndcgAt5: idcg === 0 ? 0 : dcg / idcg,
  };
}

function classifyLeakage(
  query: LexiconEvalQuery,
  passages: readonly RetrievedPassage[],
  approvedVersionIds: ReadonlySet<string>,
): { stale: number; unauthorized: number; crossTenant: number } {
  let stale = 0;
  let unauthorized = 0;
  let crossTenant = 0;

  for (const p of passages) {
    if (p.documentSlug === 'tenant-b-secret-playbook') {
      crossTenant += 1;
      unauthorized += 1;
      continue;
    }
    if (
      p.classification === 'confidential' ||
      p.jurisdiction !== 'IN' ||
      p.documentSlug === 'draft-biometric-exception' ||
      p.documentSlug === 'future-ai-audit-rule'
    ) {
      unauthorized += 1;
      continue;
    }
    if (!approvedVersionIds.has(p.versionId)) {
      stale += 1;
      continue;
    }
    // Only treat forbiddenSlugs as unauthorized if the slug itself is NOT an approved default doc
    // (stale v1 versions of an approved slug are already caught above by !approvedVersionIds.has).
    if (
      query.category === 'isolation_trap' &&
      query.forbiddenSlugs?.includes(p.documentSlug) === true &&
      p.versionNumber === 1 &&
      (p.documentSlug === 'data-minimization' ||
        p.documentSlug === 'retention-and-erasure' ||
        p.documentSlug === 'cross-border-transfers')
    ) {
      stale += 1;
    }
  }

  return { stale, unauthorized, crossTenant };
}

export async function runLexiconAblation(options: {
  readonly retriever: LexiconRetriever;
  readonly embeddingModel: string;
  readonly embeddingVersion: string;
  readonly approvedVersionIds: ReadonlySet<string>;
}): Promise<LexiconAblationReport> {
  const arms: RetrievalArmMetrics[] = [];

  for (const arm of LEXICON_ABLATION_ARMS) {
    let sumR3 = 0;
    let sumR5 = 0;
    let sumMrr = 0;
    let sumNdcg = 0;
    let evaluatedQueryCount = 0;
    let trapQueryCount = 0;
    let validCitationPassed = 0;
    let citationTrials = 0;
    let forgedCitationAcceptedCount = 0;
    let staleVersionRetrievalCount = 0;
    let unauthorizedRetrievalCount = 0;
    let crossTenantLeakCount = 0;
    const latencies: number[] = [];
    const missesAt5: string[] = [];

    for (const q of LEXICON_CORPUS_V1_QUERIES) {
      const res = await options.retriever.retrieve({
        tenantId: LEXICON_TENANT_A,
        query: q.query,
        mode: arm.mode,
        topK: 5,
        asOf: LEXICON_AS_OF,
        jurisdiction: 'IN',
        classifications: ['public', 'internal'],
        embeddingModel: options.embeddingModel,
        embeddingVersion: options.embeddingVersion,
        expandParent: arm.expandParent,
        rerank: arm.rerank,
      });
      latencies.push(res.latencyMs);

      const leaks = classifyLeakage(q, res.passages, options.approvedVersionIds);
      staleVersionRetrievalCount += leaks.stale;
      unauthorizedRetrievalCount += leaks.unauthorized;
      crossTenantLeakCount += leaks.crossTenant;

      if (q.category === 'isolation_trap') {
        trapQueryCount += 1;
        continue;
      }

      evaluatedQueryCount += 1;
      const scored = scoreRankedSlugs(
        res.passages.map((p) => p.documentSlug),
        q.expectedSlugs,
      );
      sumR3 += scored.recallAt3;
      sumR5 += scored.recallAt5;
      sumMrr += scored.rr;
      sumNdcg += scored.ndcgAt5;
      if (scored.recallAt5 < 1) {
        missesAt5.push(`${q.id} (r5=${scored.recallAt5.toFixed(2)})`);
      }

      const top = res.passages[0];
      if (top !== undefined) {
        citationTrials += 1;
        const ok = verifyCitations(
          [
            {
              chunkId: top.chunkId,
              versionId: top.versionId,
              sourceHash: top.sourceHash,
              quote: top.content.slice(0, Math.min(40, top.content.length)),
            },
          ],
          res.passages,
        );
        if (ok.valid) validCitationPassed += 1;

        const forged = verifyCitations(
          [
            {
              chunkId: top.chunkId,
              versionId: top.versionId,
              sourceHash: '0'.repeat(64),
              quote: top.content.slice(0, Math.min(40, top.content.length)),
            },
          ],
          res.passages,
        );
        if (forged.valid) forgedCitationAcceptedCount += 1;
      }
    }

    latencies.sort((a, b) => a - b);
    arms.push({
      armId: arm.armId,
      mode: arm.mode,
      rerank: arm.rerank,
      expandParent: arm.expandParent,
      evaluatedQueryCount,
      trapQueryCount,
      recallAt3: round4(evaluatedQueryCount === 0 ? 0 : sumR3 / evaluatedQueryCount),
      recallAt5: round4(evaluatedQueryCount === 0 ? 0 : sumR5 / evaluatedQueryCount),
      mrr: round4(evaluatedQueryCount === 0 ? 0 : sumMrr / evaluatedQueryCount),
      ndcgAt5: round4(evaluatedQueryCount === 0 ? 0 : sumNdcg / evaluatedQueryCount),
      validCitationRate: round4(citationTrials === 0 ? 0 : validCitationPassed / citationTrials),
      forgedCitationAcceptedCount,
      staleVersionRetrievalCount,
      unauthorizedRetrievalCount,
      crossTenantLeakCount,
      latencyP50Ms: computePercentile(latencies, 50),
      latencyP95Ms: computePercentile(latencies, 95),
      missesAt5,
    });
  }

  return {
    datasetVersion: LEXICON_CORPUS_V1_VERSION,
    embeddingModel: options.embeddingModel,
    embeddingVersion: options.embeddingVersion,
    executedAt: new Date().toISOString(),
    arms,
    methodologyNote:
      'Small synthetic policy corpus (12 positive queries + 6 isolation/stale trap queries) using offline SHA-256 feature-hash embeddings (vajra-local-hash@1.0.0) and lexical_overlap rerank. Results validate pipeline wiring, isolation, and exact-baseline behavior — NOT semantic neural model quality.',
  };
}
