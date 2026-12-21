import type {
  CitationVerificationResult,
  PolicyCitationClaim,
  RetrievedPassage,
} from '@vajra/shared-types';
import { policyCitationClaimSchema } from '@vajra/shared-types';

export interface RankedCandidateId {
  readonly chunkId: string;
  readonly rank: number; // 1-indexed
}

export interface FusedCandidateScore {
  readonly chunkId: string;
  readonly score: number;
  readonly sparseRank: number | null;
  readonly denseRank: number | null;
}

export interface ComputeRrfOptions {
  readonly rrfK?: number | undefined;
  readonly topK?: number | undefined;
}

/**
 * Reciprocal Rank Fusion over independent sparse and dense ranked lists:
 *   score(d) = sum(1 / (rrfK + rank_i(d)))
 * Ties break deterministically by best individual rank, then chunkId ascending.
 */
export function computeRrfScores(
  sparseIds: readonly string[],
  denseIds: readonly string[],
  options: ComputeRrfOptions = {},
): FusedCandidateScore[] {
  const rrfK = options.rrfK ?? 60;
  if (!Number.isInteger(rrfK) || rrfK < 1) {
    throw new Error('rrfK must be a positive integer.');
  }

  const map = new Map<
    string,
    { score: number; sparseRank: number | null; denseRank: number | null }
  >();

  const sparseSeen = new Set<string>();
  let sparseRank = 0;
  for (const id of sparseIds) {
    if (sparseSeen.has(id)) continue;
    sparseSeen.add(id);
    sparseRank += 1;
    const entry = map.get(id) ?? { score: 0, sparseRank: null, denseRank: null };
    entry.sparseRank = sparseRank;
    entry.score += 1 / (rrfK + sparseRank);
    map.set(id, entry);
  }

  const denseSeen = new Set<string>();
  let denseRank = 0;
  for (const id of denseIds) {
    if (denseSeen.has(id)) continue;
    denseSeen.add(id);
    denseRank += 1;
    const entry = map.get(id) ?? { score: 0, sparseRank: null, denseRank: null };
    entry.denseRank = denseRank;
    entry.score += 1 / (rrfK + denseRank);
    map.set(id, entry);
  }

  const fused: FusedCandidateScore[] = [...map.entries()].map(([chunkId, val]) => ({
    chunkId,
    score: val.score,
    sparseRank: val.sparseRank,
    denseRank: val.denseRank,
  }));

  fused.sort((a, b) => {
    if (Math.abs(b.score - a.score) > 1e-12) {
      return b.score - a.score;
    }
    const bestA = Math.min(
      a.sparseRank ?? Number.MAX_SAFE_INTEGER,
      a.denseRank ?? Number.MAX_SAFE_INTEGER,
    );
    const bestB = Math.min(
      b.sparseRank ?? Number.MAX_SAFE_INTEGER,
      b.denseRank ?? Number.MAX_SAFE_INTEGER,
    );
    if (bestA !== bestB) {
      return bestA - bestB;
    }
    return a.chunkId.localeCompare(b.chunkId);
  });

  return options.topK !== undefined ? fused.slice(0, options.topK) : fused;
}

function queryTerms(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .normalize('NFKC')
      .replace(/[^\p{L}\p{N}]+/gu, ' ')
      .trim()
      .split(/\s+/)
      .filter((t) => t.length >= 2),
  );
}

/**
 * Deterministic lightweight lexical-overlap rerank arm (NOT a neural cross-encoder).
 * Used as an explicit ablation arm against un-reranked sparse/dense/hybrid retrieval.
 */
export function rerankByLexicalOverlap(
  query: string,
  passages: readonly RetrievedPassage[],
  topK: number,
): RetrievedPassage[] {
  const qTerms = queryTerms(query);
  if (qTerms.size === 0) {
    return passages.slice(0, topK);
  }

  const rescored = passages.map((passage) => {
    const pTerms = queryTerms(`${passage.sectionPath} ${passage.content}`);
    let overlap = 0;
    for (const term of qTerms) {
      if (pTerms.has(term)) {
        overlap += 1;
      }
    }
    const coverage = overlap / qTerms.size;
    // Preserve base ranking signal while rewarding high exact query-term coverage.
    return {
      ...passage,
      score: Math.round((passage.score + coverage * 0.05) * 1_000_000) / 1_000_000,
    };
  });

  rescored.sort((a, b) =>
    Math.abs(b.score - a.score) > 1e-12 ? b.score - a.score : a.chunkId.localeCompare(b.chunkId),
  );
  return rescored.slice(0, topK);
}

/**
 * Verifies citation claims strictly against the exact authorized passages returned by Lexicon.
 * Rejects unknown chunk IDs, mismatched version IDs, mismatched source hashes, and quotes
 * that do not appear verbatim in the authorized passage content (or expanded parentContent).
 * Never echoes unverified quote text in `reasons`.
 */
export function verifyCitations(
  claims: readonly PolicyCitationClaim[],
  authorizedPassages: readonly RetrievedPassage[],
): CitationVerificationResult {
  const byChunkId = new Map<string, RetrievedPassage>(
    authorizedPassages.map((passage) => [passage.chunkId, passage]),
  );

  let verifiedCount = 0;
  let rejectedCount = 0;
  const reasons: string[] = [];

  for (const rawClaim of claims) {
    const parsed = policyCitationClaimSchema.safeParse(rawClaim);
    if (!parsed.success) {
      rejectedCount += 1;
      reasons.push('invalid_citation_schema');
      continue;
    }

    const claim = parsed.data;
    const passage = byChunkId.get(claim.chunkId);
    if (passage === undefined) {
      rejectedCount += 1;
      reasons.push(`unauthorized_or_unknown_chunk:${claim.chunkId}`);
      continue;
    }
    if (passage.versionId !== claim.versionId) {
      rejectedCount += 1;
      reasons.push(`version_mismatch:${claim.chunkId}`);
      continue;
    }
    if (passage.sourceHash !== claim.sourceHash) {
      rejectedCount += 1;
      reasons.push(`source_hash_mismatch:${claim.chunkId}`);
      continue;
    }
    const matchesContent = passage.content.includes(claim.quote);
    const matchesParent =
      passage.parentContent !== null && passage.parentContent.includes(claim.quote);
    if (!matchesContent && !matchesParent) {
      rejectedCount += 1;
      reasons.push(`quote_not_found_in_passage:${claim.chunkId}`);
      continue;
    }

    verifiedCount += 1;
  }

  return {
    valid: rejectedCount === 0,
    verifiedCount,
    rejectedCount,
    reasons,
  };
}
