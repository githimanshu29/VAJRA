import { z } from 'zod';

/**
 * Monotonic security decision lattice (spec section 3.2):
 * ALLOW_UNMODIFIED < ALLOW_REDACTED < REQUIRE_HUMAN_APPROVAL < BLOCK
 *
 * Higher index means strictly more restrictive.
 * Agents may recommend moving right (higher index), never left.
 */
export const DECISION_LATTICE_ORDER = [
  'ALLOW_UNMODIFIED',
  'ALLOW_REDACTED',
  'REQUIRE_HUMAN_APPROVAL',
  'BLOCK',
] as const;

export const decisionLevelSchema = z.enum(DECISION_LATTICE_ORDER);

export type DecisionLevel = z.infer<typeof decisionLevelSchema>;

export const decisionRouteSchema = z.enum(['deterministic_fast_path', 'agentic_analysis']);

export type DecisionRoute = z.infer<typeof decisionRouteSchema>;

export const policyDecisionSchema = z.strictObject({
  decisionId: z.uuid(),
  decision: decisionLevelSchema,
  baseDecision: decisionLevelSchema,
  route: decisionRouteSchema,
  policyVersion: z.string().min(1).max(64),
  ruleIds: z.array(z.string().min(1).max(128)),
  reasonCode: z.string().min(1).max(128),
  evaluatedAt: z.iso.datetime(),
});

export type PolicyDecision = z.infer<typeof policyDecisionSchema>;
