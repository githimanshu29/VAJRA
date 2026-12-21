import { pgEnum } from 'drizzle-orm/pg-core';

export const tenantStatusEnum = pgEnum('vajra_tenant_status', [
  'active',
  'suspended',
  'offboarding',
]);

export const memberRoleEnum = pgEnum('vajra_member_role', ['owner', 'admin', 'reviewer', 'viewer']);

export const memberStatusEnum = pgEnum('vajra_member_status', ['invited', 'active', 'suspended']);

export const appEnvironmentEnum = pgEnum('vajra_app_environment', [
  'development',
  'staging',
  'production',
]);

export const applicationStatusEnum = pgEnum('vajra_application_status', ['active', 'disabled']);

export const apiKeyStatusEnum = pgEnum('vajra_api_key_status', [
  'active',
  'rotating',
  'revoked',
  'expired',
]);

export const consentStatusEnum = pgEnum('vajra_consent_status', [
  'granted',
  'withdrawn',
  'expired',
]);

export const requestStatusEnum = pgEnum('vajra_request_status', [
  'received',
  'processing',
  'completed',
  'blocked',
  'pending_approval',
  'failed',
]);

export const decisionLevelEnum = pgEnum('vajra_decision_level', [
  'ALLOW_UNMODIFIED',
  'ALLOW_REDACTED',
  'REQUIRE_HUMAN_APPROVAL',
  'BLOCK',
]);

export const decisionRouteEnum = pgEnum('vajra_decision_route', [
  'deterministic_fast_path',
  'agentic_analysis',
]);

export const actorTypeEnum = pgEnum('vajra_actor_type', ['api_key', 'member', 'system', 'worker']);

export const policyVersionStatusEnum = pgEnum('vajra_policy_version_status', [
  'draft',
  'approved',
  'superseded',
  'revoked',
]);

export const policyClassificationEnum = pgEnum('vajra_policy_classification', [
  'public',
  'internal',
  'confidential',
]);
