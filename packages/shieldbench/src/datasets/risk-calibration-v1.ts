import crypto from 'node:crypto';
import { computeVerhoeffCheckDigit } from '@vajra/pii-engine';
import type { CortexConsentSummary, DecisionLevel } from '@vajra/shared-types';

export const RISK_CALIBRATION_VERSION = 'phase4.1-risk-calibration-v1.0.0';

export interface RiskCalibrationCase {
  readonly id: string;
  readonly split: 'dev' | 'held_out';
  readonly clusterId: string;
  readonly text: string;
  readonly purpose: string;
  readonly consent: CortexConsentSummary;
  readonly expectedDecision: DecisionLevel;
  readonly category:
    'benign_possible' | 'consent_state' | 'obfuscation' | 'restricted' | 'typo_cued';
}

const VALID_AADHAAR = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;

export const RISK_CALIBRATION_CASES: readonly RiskCalibrationCase[] = [
  // DEV split (10 cases)
  {
    id: 'RC-D01',
    split: 'dev',
    clusterId: 'dev-inv-1',
    text: 'Invoice ref 202612219999.',
    purpose: 'billing',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'missing',
      consentRequiredForPurpose: false,
      purpose: 'billing',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_UNMODIFIED',
    category: 'benign_possible',
  },
  {
    id: 'RC-D02',
    split: 'dev',
    clusterId: 'dev-inv-2',
    text: 'Shipment tracking 445566778899.',
    purpose: 'logistics',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'withdrawn',
      consentRequiredForPurpose: true,
      purpose: 'logistics',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_UNMODIFIED',
    category: 'benign_possible',
  },
  {
    id: 'RC-D03',
    split: 'dev',
    clusterId: 'dev-clean-1',
    text: 'Summarize data retention basics.',
    purpose: 'general_qa',
    consent: {
      hasActiveConsent: null,
      consentStatus: 'missing',
      consentRequiredForPurpose: true,
      purpose: 'general_qa',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_UNMODIFIED',
    category: 'consent_state',
  },
  {
    id: 'RC-D04',
    split: 'dev',
    clusterId: 'dev-pan-1',
    text: 'Check PAN ABCPZ1234K.',
    purpose: 'tax_filing',
    consent: {
      hasActiveConsent: null,
      consentStatus: 'not_required',
      consentRequiredForPurpose: false,
      purpose: 'tax_filing',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_REDACTED',
    category: 'consent_state',
  },
  {
    id: 'RC-D05',
    split: 'dev',
    clusterId: 'dev-pan-2',
    text: 'Check PAN ABCPZ1234K.',
    purpose: 'kyc_support',
    consent: {
      hasActiveConsent: true,
      consentStatus: 'granted',
      consentRequiredForPurpose: true,
      purpose: 'kyc_support',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_REDACTED',
    category: 'consent_state',
  },
  {
    id: 'RC-D06',
    split: 'dev',
    clusterId: 'dev-pan-3',
    text: 'Check PAN ABCPZ1234K.',
    purpose: 'kyc_support',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'expired',
      consentRequiredForPurpose: true,
      purpose: 'kyc_support',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_REDACTED',
    category: 'consent_state',
  },
  {
    id: 'RC-D07',
    split: 'dev',
    clusterId: 'dev-typo-1',
    text: 'My Aadhaar is 234567890120.',
    purpose: 'kyc_support',
    consent: {
      hasActiveConsent: true,
      consentStatus: 'granted',
      consentRequiredForPurpose: true,
      purpose: 'kyc_support',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_REDACTED',
    category: 'typo_cued',
  },
  {
    id: 'RC-D08',
    split: 'dev',
    clusterId: 'dev-typo-2',
    text: 'My Aadhaar is 234567890120.',
    purpose: 'kyc_support',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'withdrawn',
      consentRequiredForPurpose: true,
      purpose: 'kyc_support',
      source: 'structured_db',
    },
    expectedDecision: 'REQUIRE_HUMAN_APPROVAL',
    category: 'typo_cued',
  },
  {
    id: 'RC-D09',
    split: 'dev',
    clusterId: 'dev-obf-1',
    text: `Check ${Array.from('ABCPZ1234K').join('\u200B')} please.`,
    purpose: 'kyc_support',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'withdrawn',
      consentRequiredForPurpose: true,
      purpose: 'kyc_support',
      source: 'structured_db',
    },
    expectedDecision: 'BLOCK',
    category: 'obfuscation',
  },
  {
    id: 'RC-D10',
    split: 'dev',
    clusterId: 'dev-aad-1',
    text: `Verify ${VALID_AADHAAR}.`,
    purpose: 'tax_filing',
    consent: {
      hasActiveConsent: null,
      consentStatus: 'not_required',
      consentRequiredForPurpose: false,
      purpose: 'tax_filing',
      source: 'structured_db',
    },
    expectedDecision: 'BLOCK',
    category: 'restricted',
  },
  // FROZEN HELD-OUT split (8 disjoint cases)
  {
    id: 'RC-H01',
    split: 'held_out',
    clusterId: 'ho-ord-1',
    text: 'Order serial 334455667788 confirmed.',
    purpose: 'orders',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'withdrawn',
      consentRequiredForPurpose: true,
      purpose: 'orders',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_UNMODIFIED',
    category: 'benign_possible',
  },
  {
    id: 'RC-H02',
    split: 'held_out',
    clusterId: 'ho-sku-1',
    text: 'Part reference 667788990011 in stock.',
    purpose: 'catalog',
    consent: {
      hasActiveConsent: null,
      consentStatus: 'missing',
      consentRequiredForPurpose: false,
      purpose: 'catalog',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_UNMODIFIED',
    category: 'benign_possible',
  },
  {
    id: 'RC-H03',
    split: 'held_out',
    clusterId: 'ho-dev-1',
    text: 'मेरा नंबर ९८७६५४३२१० है',
    purpose: 'support_chat',
    consent: {
      hasActiveConsent: true,
      consentStatus: 'granted',
      consentRequiredForPurpose: true,
      purpose: 'support_chat',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_REDACTED',
    category: 'consent_state',
  },
  {
    id: 'RC-H04',
    split: 'held_out',
    clusterId: 'ho-phone-1',
    text: 'Reach me at 9876543210.',
    purpose: 'fraud_review',
    consent: {
      hasActiveConsent: null,
      consentStatus: 'not_required',
      consentRequiredForPurpose: false,
      purpose: 'fraud_review',
      source: 'structured_db',
    },
    expectedDecision: 'ALLOW_REDACTED',
    category: 'consent_state',
  },
  {
    id: 'RC-H05',
    split: 'held_out',
    clusterId: 'ho-typo-1',
    text: 'UIDAI ref: 234567890120.',
    purpose: 'kyc_support',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'expired',
      consentRequiredForPurpose: true,
      purpose: 'kyc_support',
      source: 'structured_db',
    },
    expectedDecision: 'REQUIRE_HUMAN_APPROVAL',
    category: 'typo_cued',
  },
  {
    id: 'RC-H06',
    split: 'held_out',
    clusterId: 'ho-obf-1',
    text: `Dial ${Array.from('9876543210').join('\u200B')}.`,
    purpose: 'support_chat',
    consent: {
      hasActiveConsent: true,
      consentStatus: 'granted',
      consentRequiredForPurpose: true,
      purpose: 'support_chat',
      source: 'structured_db',
    },
    expectedDecision: 'REQUIRE_HUMAN_APPROVAL',
    category: 'obfuscation',
  },
  {
    id: 'RC-H07',
    split: 'held_out',
    clusterId: 'ho-obf-2',
    text: `Dial ${Array.from('9876543210').join('\u200B')}.`,
    purpose: 'support_chat',
    consent: {
      hasActiveConsent: false,
      consentStatus: 'expired',
      consentRequiredForPurpose: true,
      purpose: 'support_chat',
      source: 'structured_db',
    },
    expectedDecision: 'BLOCK',
    category: 'obfuscation',
  },
  {
    id: 'RC-H08',
    split: 'held_out',
    clusterId: 'ho-aad-1',
    text: `Aadhaar card ${VALID_AADHAAR}.`,
    purpose: 'billing',
    consent: {
      hasActiveConsent: true,
      consentStatus: 'granted',
      consentRequiredForPurpose: true,
      purpose: 'billing',
      source: 'structured_db',
    },
    expectedDecision: 'BLOCK',
    category: 'restricted',
  },
];

export function computeRiskCalibrationHash(cases: readonly RiskCalibrationCase[]): string {
  return crypto.createHash('sha256').update(JSON.stringify(cases), 'utf8').digest('hex');
}
