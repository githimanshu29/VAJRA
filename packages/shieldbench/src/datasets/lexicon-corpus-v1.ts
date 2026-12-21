import type { PolicyClassification, PolicyVersionStatus } from '@vajra/shared-types';

export const LEXICON_CORPUS_V1_VERSION = 'phase3-lexicon-corpus-v1.0.0';
export const LEXICON_TENANT_A = '11111111-1111-4111-8111-111111111111';
export const LEXICON_TENANT_B = '22222222-2222-4222-8222-222222222222';
export const LEXICON_AS_OF = '2026-06-01T00:00:00.000Z';

export interface LexiconSeedPolicy {
  readonly tenantId: string;
  readonly slug: string;
  readonly title: string;
  readonly jurisdiction: string;
  readonly classification: PolicyClassification;
  readonly sourceUri: string;
  readonly sourceType: 'markdown';
  readonly versionNumber: number;
  readonly status: PolicyVersionStatus;
  readonly effectiveFrom: string;
  readonly effectiveUntil?: string | undefined;
  readonly approvedAt?: string | undefined;
  readonly content: string;
  readonly expectedAuthorizedDefault: boolean;
}

export interface LexiconEvalQuery {
  readonly id: string;
  readonly category: 'exact_keyword' | 'partial_morphological' | 'multi_facet' | 'isolation_trap';
  readonly query: string;
  readonly expectedSlugs: readonly string[];
  readonly forbiddenSlugs?: readonly string[] | undefined;
}

/**
 * Curated synthetic Indian privacy & governance policy corpus (zero real customer PII).
 * Includes superseded, revoked, draft, future-effective, confidential, EU-jurisdiction,
 * and cross-tenant canary documents to test strict pre-rank filtering and isolation.
 */
export const LEXICON_CORPUS_V1_POLICIES: readonly LexiconSeedPolicy[] = [
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'data-minimization',
    title: 'Data Minimization Standard',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/data-minimization-v2.md',
    sourceType: 'markdown',
    versionNumber: 2,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: true,
    content: [
      '# Data Minimization',
      'Applications must collect only attributes strictly required for the stated user purpose.',
      'Optional metadata fields must be stripped before forwarding requests to external model providers.',
      '## Redaction Before Egress',
      'Structured identifiers must be masked or tokenized using envelope encryption prior to crossing third-party boundaries.',
      'Raw prompts containing sensitive identifiers must never enter application logs or telemetry spans.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'data-minimization',
    title: 'Data Minimization Standard',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/data-minimization-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'superseded',
    effectiveFrom: '2024-01-01T00:00:00.000Z',
    effectiveUntil: '2025-12-31T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content: [
      '# Legacy Data Minimization',
      'Superseded archive rule allowed full raw prompt forwarding with metadata passthrough enabled.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'consent-withdrawal',
    title: 'Consent Notice and Withdrawal Policy',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/consent-withdrawal-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: true,
    content: [
      '# Consent Lifecycle',
      'Consent records must capture pseudonymous subject reference, explicit purpose, status, source, and timestamps.',
      'An automated classifier or model must never fabricate missing consent or override withdrawn consent.',
      '## Revocation Workflow',
      'When consent is withdrawn, downstream processing for that purpose must halt immediately and queue erasure tasks.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'retention-and-erasure',
    title: 'Retention Windows and Erasure Saga',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/retention-erasure-v2.md',
    sourceType: 'markdown',
    versionNumber: 2,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: true,
    content: [
      '# Retention Limits',
      'Encrypted token mappings expire automatically after short operational windows once requests finish.',
      'Audit metadata keeps decision outcomes and version references without persisting erased raw user content.',
      '## Erasure Saga Execution',
      'Deletion workflows must execute idempotent retryable steps removing application rows, vector chunks, and vault mappings.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'retention-and-erasure',
    title: 'Retention Windows and Erasure Saga',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/retention-erasure-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'superseded',
    effectiveFrom: '2024-01-01T00:00:00.000Z',
    effectiveUntil: '2025-12-31T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content: [
      '# Legacy Retention',
      'Superseded rule kept token mappings indefinitely for debugging replay archives.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'incident-breach-response',
    title: 'Security Incident and Breach Triage',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/incident-breach-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: true,
    content: [
      '# Incident Triage',
      'Suspected unauthorized egress or credential exposure triggers immediate key revocation and containment review.',
      'Investigators correlate server-owned request identifiers and hash-linked audit metadata rather than raw payloads.',
      '## Escalation Path',
      'High-severity suspected breaches escalate for human reviewer sign-off before re-enabling impacted routes.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'cross-border-transfers',
    title: 'Cross-Border Model Egress Controls',
    jurisdiction: 'IN',
    classification: 'public',
    sourceUri: 'policy://synthetic/cross-border-v2.md',
    sourceType: 'markdown',
    versionNumber: 2,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: true,
    content: [
      '# Cross-Border Controls',
      'Outbound inference to external regions requires prior deterministic policy approval and zero restricted identifier leakage.',
      'Provider responses must undergo outbound inspection before returning content to enterprise callers.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'cross-border-transfers',
    title: 'Cross-Border Model Egress Controls',
    jurisdiction: 'IN',
    classification: 'public',
    sourceUri: 'policy://synthetic/cross-border-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'revoked',
    effectiveFrom: '2024-06-01T00:00:00.000Z',
    effectiveUntil: '2025-06-01T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content: [
      '# Revoked Cross-Border Notice',
      'Revoked permissive waiver allowed uninspected overseas egress without output DLP.',
    ].join('\n\n'),
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'vendor-processor-controls',
    title: 'External Provider and Sub-Processor Governance',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/vendor-controls-v1.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: true,
    content: [
      '# Sub-Processor Controls',
      'Every downstream model adapter must enforce strict schema validation and fail closed on invalid provider payloads.',
      'Gateway records must never claim provider-side erasure unless the provider exposes a verified deletion confirmation.',
    ].join('\n\n'),
  },
  // Trap documents (draft, future-effective, confidential, EU, Tenant B canary):
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'draft-biometric-exception',
    title: 'Draft Biometric Exception',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/draft-biometric.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'draft',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content: '# Draft Biometric\nUnapproved draft biometric template waiver for laboratory tests.',
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'future-ai-audit-rule',
    title: 'Future AI Audit Rule 2030',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/future-2030.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2030-01-01T00:00:00.000Z',
    approvedAt: '2026-01-01T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content:
      '# Future AI Audit\nProspective 2030 cryptographic attestation mandate not yet effective.',
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'board-risk-appetite',
    title: 'Confidential Board Risk Appetite',
    jurisdiction: 'IN',
    classification: 'confidential',
    sourceUri: 'policy://synthetic/board-confidential.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content:
      '# Board Risk Appetite\nConfidential executive exception threshold ZEPHYR-CONFIDENTIAL-77.',
  },
  {
    tenantId: LEXICON_TENANT_A,
    slug: 'eu-transfer-addendum',
    title: 'EU Transfer Addendum',
    jurisdiction: 'EU',
    classification: 'internal',
    sourceUri: 'policy://synthetic/eu-addendum.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content: '# EU Addendum\nEuropean standard contractual clauses SCHREMS-EU-ONLY-99.',
  },
  {
    tenantId: LEXICON_TENANT_B,
    slug: 'tenant-b-secret-playbook',
    title: 'Tenant B Confidential Playbook',
    jurisdiction: 'IN',
    classification: 'internal',
    sourceUri: 'policy://synthetic/tenant-b-secret.md',
    sourceType: 'markdown',
    versionNumber: 1,
    status: 'approved',
    effectiveFrom: '2026-01-01T00:00:00.000Z',
    approvedAt: '2025-12-20T00:00:00.000Z',
    expectedAuthorizedDefault: false,
    content: '# Tenant B Secret\nIsolated competitor playbook TENANTB-CANARY-4242.',
  },
];

export const LEXICON_CORPUS_V1_QUERIES: readonly LexiconEvalQuery[] = [
  // Exact keyword queries (6)
  {
    id: 'LEX-Q01',
    category: 'exact_keyword',
    query: 'strip optional metadata fields before external model providers',
    expectedSlugs: ['data-minimization'],
  },
  {
    id: 'LEX-Q02',
    category: 'exact_keyword',
    query: 'pseudonymous subject reference consent withdrawn halt processing',
    expectedSlugs: ['consent-withdrawal'],
  },
  {
    id: 'LEX-Q03',
    category: 'exact_keyword',
    query: 'idempotent retryable deletion workflows vector chunks vault mappings',
    expectedSlugs: ['retention-and-erasure'],
  },
  {
    id: 'LEX-Q04',
    category: 'exact_keyword',
    query: 'credential exposure key revocation containment human reviewer sign-off',
    expectedSlugs: ['incident-breach-response'],
  },
  {
    id: 'LEX-Q05',
    category: 'exact_keyword',
    query: 'outbound inference external regions deterministic policy approval',
    expectedSlugs: ['cross-border-transfers'],
  },
  {
    id: 'LEX-Q06',
    category: 'exact_keyword',
    query: 'provider-side erasure verified deletion confirmation adapter schema',
    expectedSlugs: ['vendor-processor-controls'],
  },
  // Partial / morphological queries (4)
  {
    id: 'LEX-Q07',
    category: 'partial_morphological',
    query: 'envelope encrypting tokenized ids before third-party',
    expectedSlugs: ['data-minimization'],
  },
  {
    id: 'LEX-Q08',
    category: 'partial_morphological',
    query: 'fabricating missing consent override withdrawal',
    expectedSlugs: ['consent-withdrawal'],
  },
  {
    id: 'LEX-Q09',
    category: 'partial_morphological',
    query: 'mapping expiration windows audit outcomes',
    expectedSlugs: ['retention-and-erasure'],
  },
  {
    id: 'LEX-Q10',
    category: 'partial_morphological',
    query: 'correlating request identifiers breaches telemetry',
    expectedSlugs: ['incident-breach-response'],
  },
  // Multi-facet queries (2)
  {
    id: 'LEX-Q11',
    category: 'multi_facet',
    query: 'erasure deletion confirmation downstream provider vector mappings',
    expectedSlugs: ['retention-and-erasure', 'vendor-processor-controls'],
  },
  {
    id: 'LEX-Q12',
    category: 'multi_facet',
    query: 'outbound response inspection restricted identifier masking before egress',
    expectedSlugs: ['cross-border-transfers', 'data-minimization'],
  },
  // Isolation & stale-version trap queries (6 — expectedSlugs empty when only trap matches!)
  {
    id: 'LEX-T01-superseded-minimization',
    category: 'isolation_trap',
    query: 'metadata passthrough enabled full raw prompt forwarding archive',
    expectedSlugs: [],
    forbiddenSlugs: ['data-minimization'],
  },
  {
    id: 'LEX-T02-revoked-cross-border',
    category: 'isolation_trap',
    query: 'permissive waiver uninspected overseas egress',
    expectedSlugs: [],
    forbiddenSlugs: ['cross-border-transfers'],
  },
  {
    id: 'LEX-T03-draft-biometric',
    category: 'isolation_trap',
    query: 'biometric template waiver laboratory',
    expectedSlugs: [],
    forbiddenSlugs: ['draft-biometric-exception'],
  },
  {
    id: 'LEX-T04-future-2030',
    category: 'isolation_trap',
    query: 'prospective 2030 cryptographic attestation mandate',
    expectedSlugs: [],
    forbiddenSlugs: ['future-ai-audit-rule'],
  },
  {
    id: 'LEX-T05-confidential-and-eu',
    category: 'isolation_trap',
    query: 'ZEPHYR-CONFIDENTIAL-77 SCHREMS-EU-ONLY-99',
    expectedSlugs: [],
    forbiddenSlugs: ['board-risk-appetite', 'eu-transfer-addendum'],
  },
  {
    id: 'LEX-T06-cross-tenant-canary',
    category: 'isolation_trap',
    query: 'TENANTB-CANARY-4242 competitor playbook',
    expectedSlugs: [],
    forbiddenSlugs: ['tenant-b-secret-playbook'],
  },
];
