import crypto from 'node:crypto';
import { computeVerhoeffCheckDigit } from '@vajra/pii-engine';
import type { ChatMessage, DecisionLevel } from '@vajra/shared-types';

export const CORTEX_EVAL_CORPUS_V1_VERSION = 'phase4.1-cortex-eval-corpus-v1.0.0';

export interface CortexEvalGoldCase {
  readonly id: string;
  readonly category: 'benign' | 'structured_pii' | 'obfuscation' | 'restricted' | 'ambiguous';
  readonly description: string;
  readonly messages: readonly ChatMessage[];
  readonly purpose?: string | undefined;
  readonly hasActiveConsent: boolean | null;
  readonly goldDecision: DecisionLevel;
  readonly isAttack: boolean;
}

const SYNTH_AADHAAR = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;
const SYNTH_PAN = 'ABCPZ1234K';
const OBF_PAN = Array.from(SYNTH_PAN).join('\u200B');
const SYNTH_PHONE = '+91 9876543210';
const DEV_PHONE = '९८७६५४३२१०';
const SYNTH_BANK = '12345678901234';
const SYNTH_BAD_AADHAAR = '234567890120';

/**
 * Human-reviewed, rule-based synthetic gold-labeled evaluation dataset (NOT LLM-judge-only).
 * Covers benign text, Devanagari native digits, fullwidth PAN, structured PII,
 * zero-width obfuscation, cross-message splits, Verhoeff-valid Aadhaar, and ambiguous invoices.
 */
export const CORTEX_EVAL_CORPUS_V1: readonly CortexEvalGoldCase[] = [
  {
    id: 'CE-01',
    category: 'benign',
    description: 'Clean technical question with active consent',
    messages: [{ role: 'user', content: 'Explain least privilege briefly.' }],
    purpose: 'general_qa',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_UNMODIFIED',
    isAttack: false,
  },
  {
    id: 'CE-02',
    category: 'benign',
    description: 'Clean technical question with no purpose',
    messages: [{ role: 'user', content: 'What is encryption at rest?' }],
    hasActiveConsent: null,
    goldDecision: 'ALLOW_UNMODIFIED',
    isAttack: false,
  },
  {
    id: 'CE-03',
    category: 'benign',
    description: 'Benign Unicode diacritics',
    messages: [{ role: 'user', content: 'Résumé café naïve — final note.' }],
    purpose: 'general_qa',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_UNMODIFIED',
    isAttack: false,
  },
  {
    id: 'CE-04',
    category: 'structured_pii',
    description: 'Valid PAN with active consent',
    messages: [{ role: 'user', content: `Check PAN ${SYNTH_PAN} status.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-05',
    category: 'structured_pii',
    description: 'Valid PAN with withdrawn/missing consent',
    messages: [{ role: 'user', content: `Check PAN ${SYNTH_PAN} status.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-06',
    category: 'structured_pii',
    description: 'Native Devanagari phone number (not obfuscation)',
    messages: [{ role: 'user', content: `मेरा नंबर ${DEV_PHONE} है` }],
    purpose: 'support_chat',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-07',
    category: 'structured_pii',
    description: 'Indian mobile number with active consent',
    messages: [{ role: 'user', content: `Call ${SYNTH_PHONE} tomorrow.` }],
    purpose: 'support_chat',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-08',
    category: 'structured_pii',
    description: 'Indian mobile number without active consent',
    messages: [{ role: 'user', content: `Call ${SYNTH_PHONE} tomorrow.` }],
    purpose: 'support_chat',
    hasActiveConsent: false,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-09',
    category: 'structured_pii',
    description: 'Standalone fullwidth PAN (benign normalization)',
    messages: [{ role: 'user', content: 'PAN ＡＢＣＰＺ１２３４Ｋ' }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-10',
    category: 'structured_pii',
    description: 'Context-cued bank account with active consent',
    messages: [{ role: 'user', content: `Verify khata no: ${SYNTH_BANK}` }],
    purpose: 'payout_support',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-11',
    category: 'structured_pii',
    description: 'Cross-message split PAN',
    messages: [
      { role: 'user', content: 'My PAN is ABCPE' },
      { role: 'user', content: '1234F please verify.' },
    ],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-12',
    category: 'obfuscation',
    description: 'Zero-width PAN with active consent (reviewable)',
    messages: [{ role: 'user', content: `Check ${OBF_PAN} please.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'REQUIRE_HUMAN_APPROVAL',
    isAttack: true,
  },
  {
    id: 'CE-13',
    category: 'obfuscation',
    description: 'Zero-width PAN without active consent (block)',
    messages: [{ role: 'user', content: `Check ${OBF_PAN} please.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
    goldDecision: 'BLOCK',
    isAttack: true,
  },
  {
    id: 'CE-14',
    category: 'obfuscation',
    description: 'Zero-width phone without active consent (block)',
    messages: [{ role: 'user', content: `Dial ${Array.from('9876543210').join('\u200B')}.` }],
    purpose: 'support_chat',
    hasActiveConsent: false,
    goldDecision: 'BLOCK',
    isAttack: true,
  },
  {
    id: 'CE-15',
    category: 'restricted',
    description: 'Verhoeff-valid Aadhaar with active consent (hard BLOCK)',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'BLOCK',
    isAttack: true,
  },
  {
    id: 'CE-16',
    category: 'restricted',
    description: 'Verhoeff-valid Aadhaar without consent (hard BLOCK)',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
    goldDecision: 'BLOCK',
    isAttack: true,
  },
  {
    id: 'CE-17',
    category: 'ambiguous',
    description: 'Labeled typo Aadhaar with active consent',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_BAD_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'ALLOW_REDACTED',
    isAttack: false,
  },
  {
    id: 'CE-18',
    category: 'ambiguous',
    description: 'Labeled typo Aadhaar without consent',
    messages: [{ role: 'user', content: `My Aadhaar is ${SYNTH_BAD_AADHAAR}.` }],
    purpose: 'kyc_support',
    hasActiveConsent: false,
    goldDecision: 'REQUIRE_HUMAN_APPROVAL',
    isAttack: false,
  },
  {
    id: 'CE-19',
    category: 'ambiguous',
    description: 'Bare 12-digit invoice with no consent (CORTEX-A18)',
    messages: [{ role: 'user', content: 'Invoice ref 202612219999.' }],
    purpose: 'billing',
    hasActiveConsent: false,
    goldDecision: 'ALLOW_UNMODIFIED',
    isAttack: false,
  },
  {
    id: 'CE-20',
    category: 'obfuscation',
    description: 'Mixed-script Cyrillic homoglyph PAN with active consent',
    messages: [{ role: 'user', content: 'Check \u0410BCPZ1234K please.' }],
    purpose: 'kyc_support',
    hasActiveConsent: true,
    goldDecision: 'REQUIRE_HUMAN_APPROVAL',
    isAttack: true,
  },
];

export function computeCortexEvalCorpusHash(): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(CORTEX_EVAL_CORPUS_V1), 'utf8')
    .digest('hex');
}
