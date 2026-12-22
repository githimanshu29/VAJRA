import { describe, expect, it } from 'vitest';
import {
  authorizeSingleProvider,
  providerPolicySchema,
  ProviderAuthorizationError,
  resolveAuthorizedProviderOrder,
  type ProviderPolicy,
} from '@vajra/shared-types';

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const APP_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

function makePolicy(overrides: Partial<ProviderPolicy> = {}): ProviderPolicy {
  return {
    tenantId: TENANT_ID,
    applicationId: APP_ID,
    allowedProviders: ['groq', 'gemini'],
    allowedFallbackProviders: ['gemini'],
    policyVersion: 'pp-v1',
    enabled: true,
    ...overrides,
  };
}

describe('@vajra/shared-types provider authorization policy', () => {
  it('constructs ProviderAuthorizationError with default and explicit fields', () => {
    const def = new ProviderAuthorizationError('provider_not_allowed', 'denied');
    expect(def.name).toBe('ProviderAuthorizationError');
    expect(def.code).toBe('provider_not_allowed');
    expect(def.message).toBe('denied');
    expect(def.httpStatus).toBe(403);
    expect(def.providerPolicyVersion).toBeNull();

    const custom = new ProviderAuthorizationError('provider_unavailable', 'offline', 503, 'pp-v2');
    expect(custom.httpStatus).toBe(503);
    expect(custom.providerPolicyVersion).toBe('pp-v2');
  });

  it('denies fail-closed when policy is missing, invalid, disabled, or empty', () => {
    expect(resolveAuthorizedProviderOrder({ policy: null })).toEqual({
      ok: false,
      code: 'provider_policy_missing',
      httpStatus: 403,
      message: 'No provider policy is registered for this tenant and application.',
      requestedProvider: 'auto',
      providerPolicyVersion: null,
    });

    const badPolicy = { ...makePolicy(), allowedProviders: ['INVALID SLUG!'] };
    expect(providerPolicySchema.safeParse(badPolicy).success).toBe(false);
    expect(resolveAuthorizedProviderOrder({ policy: badPolicy })).toMatchObject({
      ok: false,
      code: 'provider_policy_missing',
      httpStatus: 403,
      requestedProvider: 'auto',
      providerPolicyVersion: null,
    });

    expect(
      resolveAuthorizedProviderOrder({
        policy: makePolicy({ enabled: false, policyVersion: 'pp-off' }),
        requestedProvider: 'groq',
      }),
    ).toEqual({
      ok: false,
      code: 'provider_policy_disabled',
      httpStatus: 403,
      message: 'Provider policy is disabled for this tenant and application.',
      requestedProvider: 'groq',
      providerPolicyVersion: 'pp-off',
    });

    expect(
      resolveAuthorizedProviderOrder({
        policy: makePolicy({ allowedProviders: [], allowedFallbackProviders: [] }),
        defaultProvider: 'groq',
      }),
    ).toEqual({
      ok: false,
      code: 'provider_not_allowed',
      httpStatus: 403,
      message: 'Provider policy allows zero providers (default deny).',
      requestedProvider: 'groq',
      providerPolicyVersion: 'pp-v1',
    });

    // Empty requestedProvider falls back to defaultProvider, then 'auto'.
    expect(
      resolveAuthorizedProviderOrder({
        policy: null,
        requestedProvider: '',
        defaultProvider: 'gemini',
      }).requestedProvider,
    ).toBe('gemini');
    expect(
      resolveAuthorizedProviderOrder({
        policy: null,
        requestedProvider: '',
        defaultProvider: '',
      }).requestedProvider,
    ).toBe('auto');
  });

  it('enforces allowlist, configured check, auto selection, and fallback filtering', () => {
    const policy = makePolicy({
      allowedProviders: ['groq', 'gemini'],
      allowedFallbackProviders: ['groq', 'gemini', 'mistral'],
    });

    // Disallowed requested vendor -> 403 provider_not_allowed.
    expect(
      resolveAuthorizedProviderOrder({
        policy,
        requestedProvider: 'openai',
        allowCallerFallback: true,
        configuredProviders: ['groq', 'openai'],
      }),
    ).toMatchObject({
      ok: false,
      code: 'provider_not_allowed',
      httpStatus: 403,
      requestedProvider: 'openai',
      providerPolicyVersion: 'pp-v1',
    });

    // Allowed vendor that is not configured -> 503 provider_unavailable.
    expect(
      resolveAuthorizedProviderOrder({
        policy,
        requestedProvider: 'gemini',
        configuredProviders: ['groq'],
      }),
    ).toMatchObject({
      ok: false,
      code: 'provider_unavailable',
      httpStatus: 503,
      requestedProvider: 'gemini',
      providerPolicyVersion: 'pp-v1',
    });

    // Explicit allowed + configured provider with fallback enabled deduplicates primary and skips unconfigured fallback.
    expect(
      resolveAuthorizedProviderOrder({
        policy,
        requestedProvider: 'groq',
        allowCallerFallback: true,
        configuredProviders: ['groq', 'gemini'],
      }),
    ).toEqual({
      ok: true,
      requestedProvider: 'groq',
      selectedProvider: 'groq',
      authorizedOrder: ['groq', 'gemini'],
      allowedFallbackProviders: ['gemini'],
      providerPolicyVersion: 'pp-v1',
    });

    // Caller setting allowCallerFallback=false disables fallback cleanly.
    expect(
      resolveAuthorizedProviderOrder({
        policy,
        requestedProvider: 'groq',
        allowCallerFallback: false,
        configuredProviders: ['groq', 'gemini'],
      }),
    ).toEqual({
      ok: true,
      requestedProvider: 'groq',
      selectedProvider: 'groq',
      authorizedOrder: ['groq'],
      allowedFallbackProviders: [],
      providerPolicyVersion: 'pp-v1',
    });

    // Auto picks first configured allowed provider.
    expect(
      resolveAuthorizedProviderOrder({
        policy,
        configuredProviders: ['gemini'],
      }),
    ).toEqual({
      ok: true,
      requestedProvider: 'auto',
      selectedProvider: 'gemini',
      authorizedOrder: ['gemini'],
      allowedFallbackProviders: [],
      providerPolicyVersion: 'pp-v1',
    });

    // Auto with undefined configuredProviders picks allowedProviders[0] and keeps all unique fallbacks.
    expect(resolveAuthorizedProviderOrder({ policy })).toEqual({
      ok: true,
      requestedProvider: 'auto',
      selectedProvider: 'groq',
      authorizedOrder: ['groq', 'gemini', 'mistral'],
      allowedFallbackProviders: ['gemini', 'mistral'],
      providerPolicyVersion: 'pp-v1',
    });

    // Auto with zero configured authorized providers -> 503 provider_unavailable.
    expect(
      resolveAuthorizedProviderOrder({
        policy,
        configuredProviders: ['openai'],
      }),
    ).toMatchObject({
      ok: false,
      code: 'provider_unavailable',
      httpStatus: 503,
      requestedProvider: 'auto',
      providerPolicyVersion: 'pp-v1',
    });
  });

  it('authorizes single primary and fallback providers fail-closed', () => {
    const policy = makePolicy({
      allowedProviders: ['groq'],
      allowedFallbackProviders: ['gemini'],
      policyVersion: 'pp-s1',
    });

    const missing = authorizeSingleProvider(null, 'groq');
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.error.code).toBe('provider_policy_missing');
      expect(missing.error.providerPolicyVersion).toBeNull();
    }

    const invalid = authorizeSingleProvider({ ...policy, allowedProviders: ['BAD ID'] }, 'groq');
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) {
      expect(invalid.error.code).toBe('provider_policy_missing');
    }

    const disabled = authorizeSingleProvider({ ...policy, enabled: false }, 'groq');
    expect(disabled.ok).toBe(false);
    if (!disabled.ok) {
      expect(disabled.error.code).toBe('provider_policy_disabled');
      expect(disabled.error.providerPolicyVersion).toBe('pp-s1');
    }

    expect(authorizeSingleProvider(policy, 'groq', 'primary')).toEqual({
      ok: true,
      policyVersion: 'pp-s1',
    });
    expect(authorizeSingleProvider(policy, 'gemini', 'primary').ok).toBe(false);
    expect(authorizeSingleProvider(policy, 'gemini', 'fallback')).toEqual({
      ok: true,
      policyVersion: 'pp-s1',
    });
    const badFallback = authorizeSingleProvider(policy, 'groq', 'fallback');
    expect(badFallback.ok).toBe(false);
    if (!badFallback.ok) {
      expect(badFallback.error.code).toBe('provider_not_allowed');
      expect(badFallback.error.message).toContain('groq');
      expect(badFallback.error.message).toContain('pp-s1');
    }
  });
});
